package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"go/version"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/flashguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	maxSelfUpdatePackage     = 5 << 20
	maxSelfUpdateBinary      = 24 << 20
	maxUpdateManifestBytes   = 64 << 10
	maxUpdateNotesRunes      = 4000
	updateConfirmTTL         = 10 * time.Minute
	defaultUpdateAutoConfirm = 35 * time.Second
	defaultUpdateCheckDelay  = 2 * time.Minute
	defaultUpdateCheckPeriod = 24 * time.Hour
	maxUpdateRedirects       = 3
	updateTmpfsHeadroomBytes = 4 << 20 // 4 MiB tmpfs headroom
	updateSpeedWindow        = 3 * time.Second
	updateSpeedSampleCap     = 64
)

type updatePending struct {
	token          string
	expires        time.Time
	timer          *time.Timer
	pkgPath        string
	binPath        string
	sha256         string
	binSHA256      string
	binELFSHA256   string
	size           int64
	binSize        int64
	version        string
	build          string
	publishedAt    string
	notes          string
	source         string
	manifestURL    string
	signed         bool
	signatureState string
	inPlace        bool
}

// updateStateDisk extends server.UpdateState on disk with the expected target
// ELF SHA-256 so autoConfirmUpdate can verify the actually running executable
// without changing the public API contract in internal/server.
type updateStateDisk struct {
	server.UpdateState
	TargetELFSHA256 string `json:"target_elf_sha256,omitempty"`
}

// moveBinaryRename, writeUpdateSHAFile, writeUpdatePackageFile, and
// updateMirrorPrefixes are package-internal test hooks.
var (
	moveBinaryRename             = os.Rename
	writeUpdateSHAFile           = util.AtomicWriteFile
	writeUpdatePackageFile       = copyFileAtomic
	defaultOfficialUpdateCDNBase = "https://dl.zteplus.org/"
	defaultUpdateMirrorPrefixes  = []string{
		defaultOfficialUpdateCDNBase,
		"https://gh-proxy.org/",
		"https://edgeone.gh-proxy.org/",
		"https://gh-proxy.com/",
	}
	updateMirrorPrefixes             = defaultUpdateMirrorPrefixes
	updateManifestDirectTimeout      = 5 * time.Second
	updateManifestProxyTimeout       = 10 * time.Second
	updateManifestMirrorTimeout      = 6 * time.Second
	updateMirrorHedgeDelay           = 1500 * time.Millisecond
	updatePackageDirectTimeout       = 15 * time.Second
	updatePackageProxyTimeout        = 45 * time.Second
	updatePackageMirrorTimeout       = 30 * time.Second
	updatePackageIdleTimeout         = 30 * time.Second
	updatePackageCandidateMaxTimeout = 240 * time.Second
)

func (a *App) updatePackagePath() string { return filepath.Join(a.binDir, "zteplus.xz") }
func (a *App) updateSHAFile() string     { return filepath.Join(a.binDir, "zteplus.xz.sha256") }
func (a *App) updateBackupPath() string  { return filepath.Join(a.binDir, "zteplus.xz.prev") }
func (a *App) updateBackupSHAFile() string {
	return filepath.Join(a.binDir, "zteplus.xz.prev.sha256")
}
func (a *App) directELFPath() string       { return filepath.Join(a.binDir, "zteplus") }
func (a *App) directELFSHAFile() string    { return filepath.Join(a.binDir, "zteplus.sha256") }
func (a *App) directELFMD5File() string    { return filepath.Join(a.binDir, "zteplus.md5") }
func (a *App) directELFBackupPath() string { return filepath.Join(a.binDir, "zteplus.prev") }
func (a *App) directELFBackupSHAFile() string {
	return filepath.Join(a.binDir, "zteplus.prev.sha256")
}
func (a *App) directELFBackupMD5File() string {
	return filepath.Join(a.binDir, "zteplus.prev.md5")
}
func (a *App) isDirectELFMode() bool {
	return regularFileExists(a.directELFPath()) && !regularFileExists(a.updatePackagePath())
}
func (a *App) hasUpdateBackupFile() bool {
	if a.isDirectELFMode() {
		return regularFileExists(a.directELFBackupPath())
	}
	return regularFileExists(a.updateBackupPath())
}
func (a *App) hasUpdateBackupPair() bool {
	if a.isDirectELFMode() {
		return regularFileExists(a.directELFBackupPath()) && regularFileExists(a.directELFBackupSHAFile())
	}
	return regularFileExists(a.updateBackupPath()) && regularFileExists(a.updateBackupSHAFile())
}
func (a *App) updateStatePath() string { return filepath.Join(a.binDir, "update-state.json") }

func md5FileHex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Reserve the full raw file. Compression is not guaranteed by the filesystem.
func directELFFlashEstimate(rawSize int64) int64 { return max(rawSize, 0) }

func directUpdatePeakFlashBytes(newBinSize int64, oldExists bool) int64 {
	need := directELFFlashEstimate(newBinSize) + updateSHASidecarBytes + updateStateReserveBytes + 128
	if oldExists {
		need += updateBackupSHABytes + 128
	}
	return need
}

func (a *App) decompressXZToFile(ctx context.Context, src, dst string, limit int64) error {
	release, err := flashguard.Guard(dst, limit)
	if err != nil {
		return err
	}
	defer release()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	lw := &boundedWriter{w: f, remaining: limit}
	decomp := a.updateDecompressor()
	if a.opts.UpdateDecompressor == nil && a.opts.PluginDecompressor == nil {
		decomp = BusyboxPayloadDecompressor{}
	}
	derr := decomp.Decompress(ctx, src, lw)
	serr := f.Sync()
	cerr := f.Close()
	if lw.exceeded {
		_ = os.Remove(dst)
		return fmt.Errorf("解压后超过 %.0f MiB 限制", bytesToMiB(limit))
	}
	if derr != nil {
		_ = os.Remove(dst)
		return derr
	}
	if serr != nil {
		_ = os.Remove(dst)
		return serr
	}
	return cerr
}

// UpdatePending implements server.Backend with a lock-free atomic check so
// HTTP middleware and background loops never touch flash per request.
func (a *App) UpdatePending() bool { return a.updatePendingFlag.Load() }

// removeLegacyPreUpdateConfig best-effort cleans any stray config.json.pre-update
// left by older builds before read-only trial mode replaced config snapshots.
func (a *App) removeLegacyPreUpdateConfig() {
	if a.store != nil && a.store.Path() != "" {
		_ = os.Remove(a.store.Path() + ".pre-update")
	}
}

func (a *App) flashFree(path string) (int64, error) {
	free := a.freeFunc
	if free == nil {
		free = util.FreeSpace
	}
	return free(path)
}

func (a *App) runtimeFree(path string) (int64, error) {
	if a.opts.RuntimeFreeSpace != nil {
		return a.opts.RuntimeFreeSpace(path)
	}
	return util.FreeSpace(path)
}

func (a *App) updatePreviewTTL() time.Duration {
	if a.opts.UpdatePreviewTTL > 0 {
		return a.opts.UpdatePreviewTTL
	}
	return updateConfirmTTL
}

func estDecompressedUpdateBytes(pkgSize int64) int64 {
	if pkgSize <= 0 {
		return 0
	}
	est := pkgSize * 4
	if est > maxSelfUpdateBinary {
		est = maxSelfUpdateBinary
	}
	return est
}

func (a *App) checkUpdateTmpfsSpace(runtimeDir string, need int64) error {
	if runtimeDir == "" {
		return nil
	}
	free, err := a.runtimeFree(runtimeDir)
	if err != nil {
		return fmt.Errorf("无法读取运行内存目录（tmpfs）可用空间: %w", err)
	}
	totalNeed := need + updateTmpfsHeadroomBytes
	if free < totalNeed {
		if m := a.pluginHost.signed.Load(); m != nil {
			if reclaimed := m.ReclaimStoppedRuntimeCache(); reclaimed > 0 {
				a.log.Printf("update: reclaimed %.2f MiB stopped plugin tmpfs cache", bytesToMiB(reclaimed))
				if refreshed, rerr := a.runtimeFree(runtimeDir); rerr == nil {
					free = refreshed
				}
			}
		}
	}
	if free < totalNeed {
		hint := ""
		if m := a.pluginHost.signed.Load(); m != nil && m.Summary().Running > 0 {
			hint = "；当前仍有运行中插件占用内存，可先暂时停止 1–2 个插件后重试升级"
		}
		return fmt.Errorf("运行内存目录（tmpfs）可用空间不足：可用 %.2f MiB，操作需要 %.2f MiB（含 %.2f MiB 预留）%s",
			bytesToMiB(free), bytesToMiB(totalNeed), bytesToMiB(updateTmpfsHeadroomBytes), hint)
	}
	return nil
}

// moveOrCopyUpdateBinary prefers a zero-copy chmod + os.Rename when src and dst
// reside on the same tmpfs (cutting peak tmpfs usage by up to 24 MiB), falling
// back to copyFileAtomic only on cross-device rename failure after running
// beforeCopy.
func moveOrCopyUpdateBinary(src, dst string, limit int64, perm os.FileMode, beforeCopy func() error) (moved bool, err error) {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	if err := os.Chmod(src, perm); err != nil {
		return false, err
	}
	if err := moveBinaryRename(src, dst); err == nil {
		fsyncDir(dir)
		return true, nil
	}
	if beforeCopy != nil {
		if err := beforeCopy(); err != nil {
			return false, err
		}
	}
	if err := copyFileAtomic(dst, src, limit, perm); err != nil {
		return false, err
	}
	return false, nil
}

// SetUpdateHealthCheck registers an HTTP console readiness probe invoked by
// autoConfirmUpdate before confirming a pending self-update.
func (a *App) SetUpdateHealthCheck(fn func(context.Context) error) {
	a.updateMu.Lock()
	a.updateHealthCheck = fn
	a.updateMu.Unlock()
}

// SetUpdateRestartHook registers a relaunch callback invoked when
// autoConfirmUpdate triggers an automatic rollback after detecting a binary
// mismatch.
func (a *App) SetUpdateRestartHook(fn func()) {
	a.updateMu.Lock()
	a.updateRestartHook = fn
	a.updateMu.Unlock()
}

// sweepStaleUpdateStagingFiles removes orphaned preview/rollback staging files
// left in runtimeDir from a previous crashed daemon without disturbing any
// active in-memory preview.
func (a *App) sweepStaleUpdateStagingFiles(runtimeDir string) {
	if runtimeDir == "" {
		return
	}
	keep := map[string]bool{}
	a.updateMu.Lock()
	if p := a.updatePending; p != nil {
		if p.pkgPath != "" {
			keep[filepath.Clean(p.pkgPath)] = true
		}
		if p.binPath != "" {
			keep[filepath.Clean(p.binPath)] = true
		}
	}
	a.updateMu.Unlock()

	dirs := []string{filepath.Join(runtimeDir, "tmp"), runtimeDir}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasPrefix(name, "update-preview-") &&
				!strings.HasPrefix(name, "update-pkg-") &&
				!strings.HasPrefix(name, "update-bin-") &&
				!strings.HasPrefix(name, "update-rollback-") &&
				!strings.HasPrefix(name, "core-update-pkg-") &&
				!strings.HasPrefix(name, "core-update-bin-") &&
				!strings.HasPrefix(name, "core-flash-rollback-") {
				continue
			}
			full := filepath.Clean(filepath.Join(dir, name))
			if keep[full] {
				continue
			}
			_ = os.Remove(full)
		}
	}
}

func (a *App) clearPendingUpdate() {
	a.updateMu.Lock()
	var stalePkg, staleBin string
	if p := a.updatePending; p != nil {
		if p.timer != nil {
			p.timer.Stop()
		}
		stalePkg, staleBin = p.pkgPath, p.binPath
		a.updatePending = nil
	}
	a.updateMu.Unlock()
	if stalePkg != "" {
		_ = os.Remove(stalePkg)
	}
	if staleBin != "" {
		_ = os.Remove(staleBin)
	}
}

func (a *App) updateDecompressor() Decompressor {
	if a.opts.UpdateDecompressor != nil {
		return a.opts.UpdateDecompressor
	}
	if a.opts.PluginDecompressor != nil {
		return a.opts.PluginDecompressor
	}
	return BusyboxPayloadDecompressor{}
}

func readStateDiskFile(path string) (updateStateDisk, bool, error) {
	var st updateStateDisk
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, false, nil
	}
	if err != nil {
		return st, false, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return st, false, nil
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, true, fmt.Errorf("更新状态文件损坏: %w", err)
	}
	return st, true, nil
}

func readStateFile(path string) (server.UpdateState, bool, error) {
	st, exists, err := readStateDiskFile(path)
	return st.UpdateState, exists, err
}

func (a *App) readUpdateStateDisk() (updateStateDisk, bool, error) {
	return readStateDiskFile(a.updateStatePath())
}

func (a *App) readUpdateState() (server.UpdateState, bool, error) {
	return readStateFile(a.updateStatePath())
}

func (a *App) writeUpdateStateDisk(st updateStateDisk) error {
	data, err := util.EncodeJSON(st)
	if err != nil {
		return err
	}
	return util.AtomicWriteFile(a.updateStatePath(), data, 0o600)
}

func (a *App) writeUpdateState(st server.UpdateState) error {
	return a.writeUpdateStateDisk(updateStateDisk{UpdateState: st})
}

func readSidecarSHA(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func regularFile(path string) (os.FileInfo, bool) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, false
	}
	return st, true
}

func copyFileAtomic(dst, src string, limit int64, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return util.AtomicCopy(dst, in, limit, perm)
}

const (
	updateStateReserveBytes = int64(4096)
	updateSHASidecarBytes   = int64(64 + 2 + len("zteplus.xz\n"))
	updateBackupSHABytes    = int64(64 + 2 + len("zteplus.xz.prev\n"))
)

// linkFile is a package-internal hook for testing hardlink fallback paths.
var linkFile = os.Link

func fsyncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// linkFileAtomic creates a same-directory hard link to srcPath and atomically
// renames it over dstPath (0 extra flash bytes on JFFS2/ext4/tmpfs/NTFS).
func linkFileAtomic(srcPath, dstPath string) error {
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// If srcPath and dstPath are already regular hard links to the same inode
	// (e.g. immediately after a hardlink rollback), POSIX rename(2) is a no-op
	// that would leave tmpLink orphaned; short-circuit cleanly here.
	if srcInfo, err := os.Lstat(srcPath); err == nil && srcInfo.Mode().IsRegular() {
		if dstInfo, err := os.Lstat(dstPath); err == nil && dstInfo.Mode().IsRegular() && os.SameFile(srcInfo, dstInfo) {
			fsyncDir(dir)
			return nil
		}
	}
	suffix, err := util.RandomToken(8)
	if err != nil {
		suffix = fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	tmpLink := filepath.Join(dir, "."+filepath.Base(dstPath)+".link-"+suffix)
	if err := linkFile(srcPath, tmpLink); err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(tmpLink)
	}()
	if err := os.Rename(tmpLink, dstPath); err != nil {
		return err
	}
	fsyncDir(dir)
	return nil
}

// backupPackageAtomicChecked atomically backs up or restores a package via
// zero-copy hardlink + rename, falling back to an atomic copy only when hard
// links are unsupported by the filesystem. When beforeFallback is non-nil it
// runs prior to allocating copy bytes on flash.
func backupPackageAtomicWithLimit(srcPath, dstPath string, limit int64, perm os.FileMode, fallbackBytes []byte, beforeFallback func() error) error {
	if err := linkFileAtomic(srcPath, dstPath); err == nil {
		return nil
	}
	if beforeFallback != nil {
		if err := beforeFallback(); err != nil {
			return err
		}
	}
	if fallbackBytes != nil {
		return util.AtomicWriteFile(dstPath, fallbackBytes, perm)
	}
	return copyFileAtomic(dstPath, srcPath, limit, perm)
}

func backupPackageAtomicChecked(srcPath, dstPath string, fallbackBytes []byte, beforeFallback func() error) error {
	return backupPackageAtomicWithLimit(srcPath, dstPath, maxSelfUpdatePackage, 0o644, fallbackBytes, beforeFallback)
}

// backupPackageAtomic atomically copies srcPath to dstPath, preferring a
// zero-copy hard link + atomic rename and falling back to util.AtomicWriteFile
// (or copyFileAtomic when fallbackBytes is nil) if hard links are unavailable.
func backupPackageAtomic(srcPath, dstPath string, fallbackBytes []byte) error {
	return backupPackageAtomicChecked(srcPath, dstPath, fallbackBytes, nil)
}

func updatePeakFlashBytes(newPkgSize int64, oldExists bool) int64 {
	// Backup uses a zero-copy same-filesystem hardlink (0 extra flash bytes),
	// so peak flash usage during atomic install is 1x the new package plus
	// small sidecar/state metadata files.
	need := newPkgSize + updateSHASidecarBytes + updateStateReserveBytes
	if oldExists {
		need += updateBackupSHABytes
	}
	return need
}

const updateInPlaceOverheadBytes = int64(64 * 1024)

type updateSpacePlan struct {
	mode             string // "dual", "dual_reclaim_prev", "in_place", "insufficient"
	need             int64
	freeAfter        int64
	reclaimStalePrev bool
	inPlace          bool
}

func planCompressedUpdateSpace(free, floor, pkgSize, oldSize, stalePrevBytes int64, oldExists bool) updateSpacePlan {
	dualNeed := updatePeakFlashBytes(pkgSize, oldExists)
	// Case A: Normal dual-slot fits directly.
	if free >= floor && free-dualNeed >= floor {
		return updateSpacePlan{
			mode:      "dual",
			need:      dualNeed,
			freeAfter: free - dualNeed,
		}
	}
	// Case B: Dual-slot fits after reclaiming stale .prev* backup.
	if stalePrevBytes > 0 && free+stalePrevBytes-dualNeed >= floor {
		return updateSpacePlan{
			mode:             "dual_reclaim_prev",
			need:             dualNeed,
			freeAfter:        free + stalePrevBytes - dualNeed,
			reclaimStalePrev: true,
		}
	}
	// Case C: Tight-flash RAM-backed in-place swap.
	inPlaceNeed := pkgSize + updateInPlaceOverheadBytes
	if oldExists && free+stalePrevBytes+oldSize-inPlaceNeed >= floor && free+stalePrevBytes+oldSize-pkgSize >= floor {
		return updateSpacePlan{
			mode:             "in_place",
			need:             inPlaceNeed,
			freeAfter:        free + stalePrevBytes + oldSize - pkgSize,
			reclaimStalePrev: stalePrevBytes > 0,
			inPlace:          true,
		}
	}
	// Case D: Truly insufficient flash.
	need := dualNeed
	if oldExists {
		if delta := inPlaceNeed - oldSize - stalePrevBytes; delta > 0 && delta < dualNeed {
			need = delta
		}
	}
	return updateSpacePlan{
		mode: "insufficient",
		need: need,
	}
}

func writeSyncFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	if cerr != nil {
		return cerr
	}
	fsyncDir(filepath.Dir(path))
	return nil
}

func (a *App) reclaimableUpdateBackupBytes(directMode bool) int64 {
	curPath, prevPath, prevSHAPath := a.updatePackagePath(), a.updateBackupPath(), a.updateBackupSHAFile()
	if directMode {
		curPath, prevPath, prevSHAPath = a.directELFPath(), a.directELFBackupPath(), a.directELFBackupSHAFile()
	}
	curInfo, hasCur := regularFile(curPath)
	var reclaimable int64
	if prevInfo, ok := regularFile(prevPath); ok {
		if !hasCur || !os.SameFile(curInfo, prevInfo) {
			reclaimable += prevInfo.Size()
		}
	}
	if st, ok := regularFile(prevSHAPath); ok {
		reclaimable += st.Size()
	}
	if directMode {
		if st, ok := regularFile(a.directELFBackupMD5File()); ok {
			reclaimable += st.Size()
		}
	}
	return reclaimable
}

// reclaimUpdateBackupLocked removes superseded .prev rollback files (excluding
// shared hardlink inodes when accounting freed bytes). Caller must hold
// a.updateMu.
func (a *App) reclaimUpdateBackupLocked() int64 {
	directMode := a.isDirectELFMode()
	curPath, prevPath, prevSHAPath := a.updatePackagePath(), a.updateBackupPath(), a.updateBackupSHAFile()
	if directMode {
		curPath, prevPath, prevSHAPath = a.directELFPath(), a.directELFBackupPath(), a.directELFBackupSHAFile()
	}
	curInfo, hasCur := regularFile(curPath)
	var freed int64
	if prevInfo, ok := regularFile(prevPath); ok {
		if err := os.Remove(prevPath); err == nil {
			if !hasCur || !os.SameFile(curInfo, prevInfo) {
				freed += prevInfo.Size()
			}
		} else if !errors.Is(err, os.ErrNotExist) && a.log != nil {
			a.log.Printf("update: reclaim backup %s: %v", prevPath, err)
		}
	}
	if shaInfo, ok := regularFile(prevSHAPath); ok {
		if err := os.Remove(prevSHAPath); err == nil {
			freed += shaInfo.Size()
		} else if !errors.Is(err, os.ErrNotExist) && a.log != nil {
			a.log.Printf("update: reclaim backup sidecar %s: %v", prevSHAPath, err)
		}
	}
	if directMode {
		md5Path := a.directELFBackupMD5File()
		if md5Info, ok := regularFile(md5Path); ok {
			if err := os.Remove(md5Path); err == nil {
				freed += md5Info.Size()
			} else if !errors.Is(err, os.ErrNotExist) && a.log != nil {
				a.log.Printf("update: reclaim backup sidecar %s: %v", md5Path, err)
			}
		}
	}
	if freed > 0 {
		fsyncDir(a.binDir)
	}
	return freed
}

func bytesToMiB(n int64) float64 {
	return float64(n) / (1024 * 1024)
}

func (a *App) formatUpdateSpaceError(free, need, floor int64) error {
	hint := ""
	if a.hasUpdateBackupFile() {
		hint = "（可先清理旧版备份释放空间）"
	}
	return fmt.Errorf("闪存空间不足：可用 %.2f MiB，升级需要 %.2f MiB，需保留 %.2f MiB 底线%s",
		bytesToMiB(free), bytesToMiB(need), bytesToMiB(floor), hint)
}

type boundedWriter struct {
	w         io.Writer
	remaining int64
	exceeded  bool
}

func (l *boundedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.remaining {
		l.exceeded = true
		return 0, errors.New("decompressed payload exceeds size limit")
	}
	n, err := l.w.Write(p)
	l.remaining -= int64(n)
	return n, err
}

func validateXZCRC32Header(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, 12)
	n, err := io.ReadFull(f, hdr)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	if n < 8 || !bytes.Equal(hdr[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) {
		return errors.New("升级包不是有效的 XZ 文件")
	}
	// XZ stream flags occupy bytes 6-7.  Byte 6 must be 0x00 and byte 7 low
	// nibble is the Check ID; BusyBox xzcat on BE5100 only supports CRC32 (0x01).
	if hdr[6] != 0x00 || hdr[7] != 0x01 {
		return errors.New("升级包必须使用 CRC32 校验的 XZ 流（拒绝 CRC64/SHA-256）")
	}
	return nil
}

func decodeUpdateSignature(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len(s) == 128 {
		if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.SignatureSize {
			return raw, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil {
			if len(raw) != ed25519.SignatureSize {
				return nil, errors.New("Ed25519 签名长度无效")
			}
			return raw, nil
		}
	}
	return nil, errors.New("签名格式无效（需要 base64 或 hex 编码的 Ed25519 签名）")
}

func (a *App) updatePublicKeyPath(cfg config.Config) string {
	for _, p := range []string{cfg.Update.PublicKeyPath, cfg.Update.ReleasePubkeyPath, cfg.Plugins.PublicKeyPath} {
		if strings.TrimSpace(p) != "" {
			return strings.TrimSpace(p)
		}
	}
	return ""
}

func loadUpdatePublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("无法读取发布公钥: %w", err)
	}
	if len(raw) > 16<<10 {
		return nil, errors.New("发布公钥文件过大")
	}
	text := strings.TrimSpace(string(raw))
	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errors.New("发布公钥 PEM 格式无效")
		}
		key, ok := parsed.(ed25519.PublicKey)
		if !ok || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("发布公钥不是 Ed25519")
		}
		return key, nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) == 64 {
			if b, err := hex.DecodeString(line); err == nil && len(b) == ed25519.PublicKeySize {
				return ed25519.PublicKey(b), nil
			}
		}
		key, err := DecodeEd25519PublicKey(line)
		if err != nil {
			return nil, errors.New("发布公钥格式无效")
		}
		return key, nil
	}
	return nil, errors.New("发布公钥文件为空")
}

// BuiltinReleasePublicKey is the embedded Ed25519 release signing public key
// (base64, 32 bytes) used when no custom public key file is configured.
// Fork builds may override it with -ldflags "-X zteplus/internal/app.BuiltinReleasePublicKey=...".
var BuiltinReleasePublicKey = "wbdmnfGT8EiOeKEdNnMVhfLo+AUcdJqOX52K1Ljzc+4="

var embeddedSigMagic = []byte("ZTEPSIG1")

const embeddedSigTrailerLen = 8 + ed25519.SignatureSize + 8

func resolveUpdateVerifyKey(keyPath string) (ed25519.PublicKey, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath != "" {
		return loadUpdatePublicKey(keyPath)
	}
	if builtin := strings.TrimSpace(BuiltinReleasePublicKey); builtin != "" {
		key, err := DecodeEd25519PublicKey(builtin)
		if err != nil {
			return nil, errors.New("内置发布公钥格式无效")
		}
		return key, nil
	}
	return nil, errors.New("升级包附带签名，但未配置发布公钥")
}

func verifyEmbeddedBinarySignature(binPath, keyPath string) (bool, string, error) {
	binPath = strings.TrimSpace(binPath)
	if binPath == "" {
		return false, "unsigned", nil
	}
	f, err := os.Open(binPath)
	if err != nil {
		return false, "", err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return false, "", err
	}
	size := st.Size()
	if size <= embeddedSigTrailerLen || size > maxSelfUpdateBinary {
		_ = f.Close()
		return false, "unsigned", nil
	}
	trailer := make([]byte, embeddedSigTrailerLen)
	_, err = f.ReadAt(trailer, size-embeddedSigTrailerLen)
	_ = f.Close()
	if err != nil {
		return false, "", err
	}
	if !bytes.Equal(trailer[:8], embeddedSigMagic) || !bytes.Equal(trailer[embeddedSigTrailerLen-8:], embeddedSigMagic) {
		return false, "unsigned", nil
	}
	key, err := resolveUpdateVerifyKey(keyPath)
	if err != nil {
		return false, "", err
	}
	bin, err := os.ReadFile(binPath)
	if err != nil {
		return false, "", err
	}
	if len(bin) <= embeddedSigTrailerLen || len(bin) > maxSelfUpdateBinary {
		return false, "", errors.New("升级包内嵌签名长度无效")
	}
	payload := bin[:len(bin)-embeddedSigTrailerLen]
	sig := bin[len(bin)-embeddedSigTrailerLen+8 : len(bin)-8]
	if !ed25519.Verify(key, payload, sig) {
		return false, "", errors.New("升级包内嵌 Ed25519 签名校验失败")
	}
	return true, "verified", nil
}

func verifyUpdateSignature(cfg config.Config, pkgPath, binPath, sigText, keyPath string) (bool, string, error) {
	sigText = strings.TrimSpace(sigText)
	if sigText == "" {
		return verifyEmbeddedBinarySignature(binPath, keyPath)
	}
	key, err := resolveUpdateVerifyKey(keyPath)
	if err != nil {
		return false, "", err
	}
	sig, err := decodeUpdateSignature(sigText)
	if err != nil {
		return false, "", err
	}
	pkg, err := os.ReadFile(pkgPath)
	if err != nil {
		return false, "", err
	}
	if len(pkg) > maxSelfUpdatePackage || !ed25519.Verify(key, pkg, sig) {
		return false, "", errors.New("升级包 Ed25519 签名校验失败")
	}
	return true, "verified", nil
}

func (a *App) validateRemoteURL(raw string) error {
	if validator := a.opts.UpdateURLValidator; validator != nil {
		if err := validator(raw); err != nil {
			if errors.Is(err, errFeedPolicy) {
				return err
			}
			return feedPolicyError{err.Error()}
		}
		return nil
	}
	return validatePublicFeedURL(raw)
}

func (a *App) remoteCheckRedirect(validate func(context.Context, string) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > maxUpdateRedirects {
			return feedPolicyError{"重定向次数过多"}
		}
		if err := validate(req.Context(), req.URL.String()); err != nil {
			if errors.Is(err, errFeedPolicy) {
				return err
			}
			return feedPolicyError{err.Error()}
		}
		for _, prev := range via {
			if !strings.EqualFold(req.URL.Host, prev.URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
				break
			}
		}
		return nil
	}
}

func (a *App) remoteHTTPClient() *http.Client {
	checkRedirect := a.remoteCheckRedirect(func(_ context.Context, next string) error {
		return a.validateRemoteURL(next)
	})
	if c := a.opts.UpdateHTTPClient; c != nil {
		cp := *c
		cp.CheckRedirect = checkRedirect
		if cp.Timeout == 0 {
			cp.Timeout = 30 * time.Second
		}
		return &cp
	}
	tr := &http.Transport{
		DialContext:           dialFeed,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
	}
	caPath := filepath.Join(filepath.Dir(a.store.Path()), "ca-certificates.crt")
	if pool, err := util.LoadCertPool(caPath); err == nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       30 * time.Second,
		CheckRedirect: checkRedirect,
	}
}

func resetRemoteWriter(dst io.Writer) bool {
	switch w := dst.(type) {
	case interface{ Reset() }:
		w.Reset()
		return true
	case interface {
		Truncate(int64) error
		Seek(int64, int) (int64, error)
	}:
		if err := w.Truncate(0); err != nil {
			return false
		}
		_, err := w.Seek(0, io.SeekStart)
		return err == nil
	default:
		return false
	}
}

type remoteFetchOpts struct {
	caPath                string
	directDial            func(ctx context.Context, network, addr string) (net.Conn, error)
	validateURL           func(string) error
	directTLS             *tls.Config
	directTimeout         time.Duration
	idleTimeout           time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	onProgress            func(downloaded, total, speedBps int64, gotBytes bool)
}

type updateSpeedSample struct {
	at    time.Time
	bytes int64
}

type updateSpeedTracker struct {
	samples      [updateSpeedSampleCap]updateSpeedSample
	head         int
	count        int
	lastAppendAt time.Time
	lastEmit     time.Time
	lastBytes    int64
}

func (t *updateSpeedTracker) reset(now time.Time) {
	t.head = 1
	t.count = 1
	t.lastAppendAt = now
	t.lastEmit = now
	t.lastBytes = 0
	t.samples[0] = updateSpeedSample{at: now, bytes: 0}
}

func (t *updateSpeedTracker) record(now time.Time, total int64) {
	if t.count == 0 {
		t.samples[0] = updateSpeedSample{at: now, bytes: total}
		t.head = 1
		t.count = 1
		t.lastAppendAt = now
		return
	}
	lastIdx := (t.head - 1 + updateSpeedSampleCap) % updateSpeedSampleCap
	if t.count >= 2 && now.Sub(t.lastAppendAt) < 100*time.Millisecond {
		t.samples[lastIdx] = updateSpeedSample{at: now, bytes: total}
		return
	}
	t.samples[t.head] = updateSpeedSample{at: now, bytes: total}
	t.head = (t.head + 1) % updateSpeedSampleCap
	if t.count < updateSpeedSampleCap {
		t.count++
	}
	t.lastAppendAt = now
}

func (t *updateSpeedTracker) speedBps(now time.Time) int64 {
	if t.count < 2 {
		return 0
	}
	cutoff := now.Add(-updateSpeedWindow)
	newestIdx := (t.head - 1 + updateSpeedSampleCap) % updateSpeedSampleCap
	newest := t.samples[newestIdx]
	oldestPos := (t.head - t.count + updateSpeedSampleCap) % updateSpeedSampleCap
	anchor := t.samples[oldestPos]
	for i := 1; i < t.count-1; i++ {
		idx := (oldestPos + i) % updateSpeedSampleCap
		if t.samples[idx].at.After(cutoff) {
			break
		}
		anchor = t.samples[idx]
	}
	dt := newest.at.Sub(anchor.at)
	if dt < 100*time.Millisecond || newest.bytes <= anchor.bytes {
		return 0
	}
	return int64(float64(newest.bytes-anchor.bytes) / dt.Seconds())
}

func dialPublicWithTimeout(perIP time.Duration) func(context.Context, string, string) (net.Conn, error) {
	if perIP <= 0 {
		perIP = 5 * time.Second
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Timeout: perIP}
		var publicCount int
		var lastErr error
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !publicFeedIP(ip) {
				continue
			}
			publicCount++
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if publicCount == 0 {
			return nil, feedPolicyError{"拒绝访问内网、回环或保留地址"}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("订阅地址不可达")
	}
}

func clampFetchTimeout(val, fallback, max time.Duration) time.Duration {
	if val <= 0 {
		val = fallback
	}
	if max > 0 && val > max {
		return max
	}
	return val
}

func (a *App) updateCAPath() string {
	return filepath.Join(filepath.Dir(a.store.Path()), "ca-certificates.crt")
}

func (a *App) fetchRemoteAttempt(
	ctx context.Context,
	client *http.Client,
	raw string,
	limit int64,
	dst io.Writer,
	idleTimeout time.Duration,
	onProgress func(downloaded, total, speedBps int64, gotBytes bool),
) (int64, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return 0, false, errors.New("地址格式无效")
	}
	req.Header.Set("User-Agent", "zteplus-update")
	resp, err := client.Do(req)
	if err != nil {
		var policyErr feedPolicyError
		if errors.As(err, &policyErr) {
			return 0, false, policyErr
		}
		if errors.Is(err, errFeedPolicy) {
			return 0, false, err
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return 0, false, context.Canceled
		}
		return 0, true, errors.New("下载失败，请检查路由器联网、DNS、时间及 HTTPS 证书")
	}
	var (
		closeOnce sync.Once
		stalled   atomic.Bool
	)
	closeBody := func() {
		closeOnce.Do(func() {
			_ = resp.Body.Close()
		})
	}
	defer closeBody()

	stopCtxClose := context.AfterFunc(ctx, closeBody)
	defer stopCtxClose()

	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("远端返回 HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return 0, false, fmt.Errorf("远端文件超过 %d 字节限制", limit)
	}

	var idleTimer *time.Timer
	if idleTimeout > 0 {
		idleTimer = time.AfterFunc(idleTimeout, func() {
			stalled.Store(true)
			closeBody()
		})
		defer idleTimer.Stop()
	}

	totalExpected := resp.ContentLength
	if totalExpected < 0 {
		totalExpected = 0
	}
	var tracker updateSpeedTracker
	tracker.reset(time.Now())
	if onProgress != nil {
		onProgress(0, totalExpected, 0, false)
	}

	buf := make([]byte, 32<<10)
	var totalRead int64
	hadFirstByte := false
	for {
		remaining := (limit + 1) - totalRead
		if remaining <= 0 {
			return totalRead, false, fmt.Errorf("远端文件超过 %d 字节限制", limit)
		}
		chunk := buf
		if int64(len(chunk)) > remaining {
			chunk = chunk[:remaining]
		}
		n, rerr := resp.Body.Read(chunk)
		now := time.Now()
		gotBytes := n > 0
		firstBytes := false
		if gotBytes {
			if idleTimer != nil && !stalled.Load() {
				idleTimer.Reset(idleTimeout)
			}
			written, werr := dst.Write(chunk[:n])
			totalRead += int64(written)
			if werr != nil {
				return totalRead, true, errors.New("写入暂存文件失败")
			}
			tracker.record(now, totalRead)
			if !hadFirstByte {
				hadFirstByte = true
				firstBytes = true
			}
		}
		if onProgress != nil && (firstBytes || rerr != nil || totalRead-tracker.lastBytes >= 64<<10 || now.Sub(tracker.lastEmit) >= 120*time.Millisecond) {
			tracker.lastEmit = now
			tracker.lastBytes = totalRead
			onProgress(totalRead, totalExpected, tracker.speedBps(now), gotBytes)
		}
		if totalRead > limit {
			return totalRead, false, fmt.Errorf("远端文件超过 %d 字节限制", limit)
		}
		if rerr == io.EOF {
			if errors.Is(ctx.Err(), context.Canceled) {
				return totalRead, false, context.Canceled
			}
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return totalRead, true, errors.New("下载升级包超时")
			}
			return totalRead, false, nil
		}
		if rerr != nil {
			if stalled.Load() {
				return totalRead, true, errors.New("下载停滞超时")
			}
			if errors.Is(ctx.Err(), context.Canceled) {
				return totalRead, false, context.Canceled
			}
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return totalRead, true, errors.New("下载升级包超时")
			}
			return totalRead, true, errors.New("下载中断")
		}
	}
}

func (a *App) fetchRemoteWithOpts(ctx context.Context, raw string, limit int64, dst io.Writer, opts remoteFetchOpts) (int64, error) {
	validateURL := opts.validateURL
	if validateURL == nil {
		validateURL = validatePublicFeedURL
	}
	if err := validateURL(raw); err != nil {
		return 0, err
	}
	tlsCfg := opts.directTLS
	if tlsCfg == nil && opts.caPath != "" {
		if pool, err := util.LoadCertPool(opts.caPath); err == nil {
			tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		} else if errors.Is(err, util.ErrInvalidPEMBundle) {
			return 0, errors.New("订阅证书库无效")
		}
	}
	dial := opts.directDial
	if dial == nil {
		dial = dialFeed
	}
	directTimeout := opts.directTimeout
	if directTimeout <= 0 {
		directTimeout = 20 * time.Second
	}
	directTr := &http.Transport{
		DialContext:           dial,
		DisableKeepAlives:     true,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   clampFetchTimeout(opts.tlsHandshakeTimeout, 8*time.Second, directTimeout),
		ResponseHeaderTimeout: clampFetchTimeout(opts.responseHeaderTimeout, 12*time.Second, directTimeout),
	}
	defer directTr.CloseIdleConnections()
	clientTimeout := directTimeout
	if opts.idleTimeout > 0 {
		clientTimeout = 0
	}
	directClient := &http.Client{
		Transport: directTr,
		Timeout:   clientTimeout,
		CheckRedirect: a.remoteCheckRedirect(func(_ context.Context, next string) error {
			return validateURL(next)
		}),
	}
	directCtx, directCancel := context.WithTimeout(ctx, directTimeout)
	defer directCancel()
	n, _, err := a.fetchRemoteAttempt(directCtx, directClient, raw, limit, dst, opts.idleTimeout, opts.onProgress)
	return n, err
}

func (a *App) fetchRemote(ctx context.Context, raw string, limit int64, dst io.Writer) (int64, error) {
	if err := a.validateRemoteURL(raw); err != nil {
		return 0, err
	}
	if a.opts.UpdateHTTPClient != nil {
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		n, _, err := a.fetchRemoteAttempt(tctx, a.remoteHTTPClient(), raw, limit, dst, 0, nil)
		return n, err
	}
	return a.fetchRemoteWithOpts(ctx, raw, limit, dst, remoteFetchOpts{
		caPath:      a.updateCAPath(),
		validateURL: a.validateRemoteURL,
	})
}

func (a *App) manifestCanonicalFetchOpts(rawURL string) remoteFetchOpts {
	if isOfficialGitHubReleaseURL(rawURL) {
		return remoteFetchOpts{
			caPath:                a.updateCAPath(),
			validateURL:           a.validateRemoteURL,
			directTimeout:         updateManifestDirectTimeout,
			tlsHandshakeTimeout:   3500 * time.Millisecond,
			responseHeaderTimeout: 4500 * time.Millisecond,
			directDial:            dialPublicWithTimeout(2500 * time.Millisecond),
		}
	}
	return remoteFetchOpts{
		caPath:        a.updateCAPath(),
		validateURL:   a.validateRemoteURL,
		directTimeout: 12 * time.Second,
	}
}

func (a *App) manifestMirrorFetchOpts() remoteFetchOpts {
	return remoteFetchOpts{
		caPath:                a.updateCAPath(),
		validateURL:           a.validateRemoteURL,
		directTimeout:         updateManifestMirrorTimeout,
		tlsHandshakeTimeout:   4 * time.Second,
		responseHeaderTimeout: 5 * time.Second,
		directDial:            dialPublicWithTimeout(3 * time.Second),
	}
}

func (a *App) packageCandidateFetchOpts(cand updateMirrorCandidate) remoteFetchOpts {
	maxTimeout := updatePackageCandidateMaxTimeout
	if maxTimeout <= 0 {
		maxTimeout = 240 * time.Second
	}
	if cand.mirror != "" {
		return remoteFetchOpts{
			caPath:                a.updateCAPath(),
			validateURL:           a.validateRemoteURL,
			directTimeout:         maxTimeout,
			idleTimeout:           updatePackageIdleTimeout,
			tlsHandshakeTimeout:   6 * time.Second,
			responseHeaderTimeout: 12 * time.Second,
		}
	}
	if isOfficialGitHubReleaseURL(cand.url) {
		return remoteFetchOpts{
			caPath:                a.updateCAPath(),
			validateURL:           a.validateRemoteURL,
			directTimeout:         maxTimeout,
			idleTimeout:           updatePackageIdleTimeout,
			tlsHandshakeTimeout:   6 * time.Second,
			responseHeaderTimeout: 10 * time.Second,
		}
	}
	return remoteFetchOpts{
		caPath:                a.updateCAPath(),
		validateURL:           a.validateRemoteURL,
		directTimeout:         maxTimeout,
		idleTimeout:           updatePackageIdleTimeout,
		tlsHandshakeTimeout:   6 * time.Second,
		responseHeaderTimeout: 12 * time.Second,
	}
}

func updateMirrorLabel(mirror string) string {
	m := strings.TrimSpace(mirror)
	if m == "" {
		return "GitHub 直连"
	}
	host := m
	if u, err := url.Parse(m); err == nil && u.Host != "" {
		host = u.Host
	} else if !strings.Contains(m, "://") {
		if u, err := url.Parse("https://" + m); err == nil && u.Host != "" {
			host = u.Host
		}
	}
	if strings.EqualFold(host, "dl.zteplus.org") {
		return "官方加速 dl.zteplus.org"
	}
	return "镜像 " + host
}

func packageProgressCallback(ctx context.Context, manifestSize int64) func(downloaded, total, speedBps int64, gotBytes bool) {
	hooks := server.UpdateProgressFromContext(ctx)
	if hooks.Update == nil && hooks.MarkByteAt == nil {
		return nil
	}
	return func(downloaded, total, speedBps int64, gotBytes bool) {
		if gotBytes && hooks.MarkByteAt != nil {
			hooks.MarkByteAt(time.Now())
		}
		if hooks.Update != nil {
			hooks.Update(func(p *server.UpdateProgress) {
				p.Active = true
				p.Phase = "downloading"
				if total > 0 {
					p.TotalBytes = total
				} else if manifestSize > 0 {
					p.TotalBytes = manifestSize
				}
				shown := downloaded
				if p.TotalBytes > 0 && shown > p.TotalBytes {
					shown = p.TotalBytes
				}
				p.DownloadedBytes = shown
				p.SpeedBps = speedBps
				if gotBytes {
					p.StalledSec = 0
				}
			})
		}
	}
}

func (a *App) fetchManifestCanonical(ctx context.Context, rawURL string, dst io.Writer) (int64, error) {
	if a.opts.UpdateHTTPClient != nil {
		return a.fetchRemote(ctx, rawURL, maxUpdateManifestBytes, dst)
	}
	return a.fetchRemoteWithOpts(ctx, rawURL, maxUpdateManifestBytes, dst, a.manifestCanonicalFetchOpts(rawURL))
}

func (a *App) fetchManifestMirror(ctx context.Context, mirroredURL string, dst io.Writer) (int64, error) {
	if a.opts.UpdateHTTPClient != nil {
		return a.fetchRemote(ctx, mirroredURL, maxUpdateManifestBytes, dst)
	}
	return a.fetchRemoteWithOpts(ctx, mirroredURL, maxUpdateManifestBytes, dst, a.manifestMirrorFetchOpts())
}

func (a *App) fetchPackageCandidateWithLimit(ctx context.Context, cand updateMirrorCandidate, limit int64, dst io.Writer) (int64, error) {
	return a.fetchPackageCandidateWithMeta(ctx, cand, limit, 0, dst)
}

func (a *App) fetchPackageCandidateWithMeta(ctx context.Context, cand updateMirrorCandidate, limit, manifestSize int64, dst io.Writer) (int64, error) {
	opts := a.packageCandidateFetchOpts(cand)
	opts.onProgress = packageProgressCallback(ctx, manifestSize)
	if a.opts.UpdateHTTPClient != nil {
		if err := a.validateRemoteURL(cand.url); err != nil {
			return 0, err
		}
		cp := *a.opts.UpdateHTTPClient
		cp.Timeout = 0
		cp.CheckRedirect = a.remoteCheckRedirect(func(_ context.Context, next string) error {
			return a.validateRemoteURL(next)
		})
		candTimeout := opts.directTimeout
		if candTimeout <= 0 {
			candTimeout = updatePackageCandidateMaxTimeout
		}
		candCtx, candCancel := context.WithTimeout(ctx, candTimeout)
		defer candCancel()
		n, _, err := a.fetchRemoteAttempt(candCtx, &cp, cand.url, limit, dst, opts.idleTimeout, opts.onProgress)
		return n, err
	}
	return a.fetchRemoteWithOpts(ctx, cand.url, limit, dst, opts)
}

func sanitizeUpdateNotes(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if r := []rune(s); len(r) > maxUpdateNotesRunes {
		return string(r[:maxUpdateNotesRunes-1]) + "…"
	}
	return s
}

func parseUpdateManifest(raw []byte) (server.UpdateManifest, error) {
	var man server.UpdateManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&man); err != nil {
		return man, errors.New("发布清单 JSON 格式无效")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return man, errors.New("发布清单包含多余内容")
	}
	man.Version = strings.TrimSpace(man.Version)
	man.Build = strings.TrimSpace(man.Build)
	man.PublishedAt = strings.TrimSpace(man.PublishedAt)
	man.URL = strings.TrimSpace(man.URL)
	man.SHA256 = strings.ToLower(strings.TrimSpace(man.SHA256))
	man.Signature = strings.TrimSpace(man.Signature)
	man.ManifestSignature = strings.TrimSpace(man.ManifestSignature)
	if man.Version == "" || len(man.Version) > 64 || strings.ContainsAny(man.Version, "\r\n\t") {
		return man, errors.New("发布清单 version 无效")
	}
	if strings.ContainsAny(man.Build, "\r\n") || strings.ContainsAny(man.PublishedAt, "\r\n") {
		return man, errors.New("发布清单元数据包含非法换行符")
	}
	if man.URL == "" || len(man.URL) > 4096 || strings.ContainsAny(man.URL, "\r\n") {
		return man, errors.New("发布清单 url 无效")
	}
	if !isSHA256Hex(man.SHA256) {
		return man, errors.New("发布清单 sha256 必须为 64 位十六进制")
	}
	if man.Size < 0 || man.Size > maxSelfUpdatePackage {
		return man, fmt.Errorf("发布清单 size 必须在 0 至 %d 字节之间", maxSelfUpdatePackage)
	}
	if len(man.Notes) > maxUpdateManifestBytes {
		return man, errors.New("发布清单说明过长")
	}
	man.Notes = sanitizeUpdateNotes(man.Notes)
	for i := range man.Files {
		man.Files[i].Name = strings.TrimSpace(man.Files[i].Name)
		man.Files[i].Kind = strings.TrimSpace(man.Files[i].Kind)
		man.Files[i].URL = strings.TrimSpace(man.Files[i].URL)
		man.Files[i].SHA256 = strings.ToLower(strings.TrimSpace(man.Files[i].SHA256))
		for _, v := range []string{man.Files[i].Kind, man.Files[i].Name, man.Files[i].SHA256, man.Files[i].URL} {
			if strings.ContainsAny(v, "\r\n|") {
				return man, errors.New("发布清单文件项包含非法分隔字符")
			}
		}
	}
	if man.Signature != "" {
		if _, err := decodeUpdateSignature(man.Signature); err != nil {
			return man, errors.New("发布清单 signature 格式无效")
		}
	}
	if man.ManifestSignature != "" {
		if _, err := decodeUpdateSignature(man.ManifestSignature); err != nil {
			return man, errors.New("发布清单 manifest_signature 格式无效")
		}
	}
	return man, nil
}

// canonicalManifestPayload builds the deterministic ZTEPLUS-MANIFEST-V1 signing
// payload matching .github/workflows/release.yml and companion/core/workflow/manifest_sig.go.
func canonicalManifestPayload(m server.UpdateManifest) []byte {
	files := make([]server.UpdateManifestFile, len(m.Files))
	copy(files, m.Files)
	sort.SliceStable(files, func(i, j int) bool {
		ki, kj := strings.TrimSpace(files[i].Kind), strings.TrimSpace(files[j].Kind)
		if ki != kj {
			return ki < kj
		}
		ni, nj := strings.TrimSpace(files[i].Name), strings.TrimSpace(files[j].Name)
		if ni != nj {
			return ni < nj
		}
		return strings.TrimSpace(files[i].URL) < strings.TrimSpace(files[j].URL)
	})

	var b strings.Builder
	b.WriteString("ZTEPLUS-MANIFEST-V1\n")
	fmt.Fprintf(&b, "version=%s\n", strings.TrimSpace(m.Version))
	fmt.Fprintf(&b, "build=%s\n", strings.TrimSpace(m.Build))
	fmt.Fprintf(&b, "published_at=%s\n", strings.TrimSpace(m.PublishedAt))
	fmt.Fprintf(&b, "url=%s\n", strings.TrimSpace(m.URL))
	fmt.Fprintf(&b, "sha256=%s\n", strings.ToLower(strings.TrimSpace(m.SHA256)))
	fmt.Fprintf(&b, "size=%d\n", m.Size)
	for _, f := range files {
		fmt.Fprintf(&b, "file=%s|%s|%s|%s\n",
			strings.TrimSpace(f.Kind),
			strings.TrimSpace(f.Name),
			strings.ToLower(strings.TrimSpace(f.SHA256)),
			strings.TrimSpace(f.URL))
	}
	return []byte(b.String())
}

func verifyManifestSignature(man server.UpdateManifest, keyPath string) error {
	sigText := strings.TrimSpace(man.ManifestSignature)
	if sigText == "" {
		return nil
	}
	for _, field := range []struct {
		name, value string
	}{
		{"version", man.Version},
		{"build", man.Build},
		{"published_at", man.PublishedAt},
		{"url", man.URL},
		{"sha256", man.SHA256},
	} {
		if strings.ContainsAny(field.value, "\r\n") {
			return fmt.Errorf("发布清单字段 %s 包含非法换行符", field.name)
		}
	}
	for _, f := range man.Files {
		for _, v := range []string{f.Kind, f.Name, f.SHA256, f.URL} {
			if strings.ContainsAny(v, "\r\n|") {
				return errors.New("发布清单文件项包含非法分隔字符")
			}
		}
	}
	key, err := resolveUpdateVerifyKey(keyPath)
	if err != nil {
		return fmt.Errorf("发布清单签名校验失败: %w", err)
	}
	sig, err := decodeUpdateSignature(sigText)
	if err != nil {
		return fmt.Errorf("发布清单 manifest_signature 格式无效: %w", err)
	}
	payload := canonicalManifestPayload(man)
	if !ed25519.Verify(key, payload, sig) {
		return errors.New("发布清单 Ed25519 签名（manifest_signature）校验失败")
	}
	return nil
}

type parsedSemver struct {
	nums [3]int
	pre  string
}

func parseSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if core, _, ok := strings.Cut(s, "+"); ok {
		s = core
	}
	core, pre, _ := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return parsedSemver{}, false
	}
	var out parsedSemver
	out.pre = pre
	for i, part := range parts {
		if part == "" {
			return parsedSemver{}, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return parsedSemver{}, false
		}
		out.nums[i] = n
	}
	return out, true
}

func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1 // release > prerelease
	}
	if b == "" {
		return -1
	}
	ap, bp := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		an, aerr := strconv.Atoi(ap[i])
		bn, berr := strconv.Atoi(bp[i])
		if aerr == nil && berr == nil {
			if an < bn {
				return -1
			}
			return 1
		}
		return strings.Compare(ap[i], bp[i])
	}
	if len(ap) < len(bp) {
		return -1
	}
	return 1
}

// currentReleaseVersion returns the build-injected release version when
// buildStamp starts with a semver (e.g. "0.4.13-rc3+bc3dc9e"), falling back
// to model.Version for dev builds.
func currentReleaseVersion() string {
	cand, _, _ := strings.Cut(strings.TrimSpace(buildStamp), "+")
	if _, ok := parseSemver(cand); ok {
		return strings.TrimPrefix(cand, "v")
	}
	return model.Version
}

// compareReleaseVersions returns >0 when latest is newer than current.
func compareReleaseVersions(latest, current string) int {
	if la, okL := parseSemver(latest); okL {
		if cu, okC := parseSemver(current); okC {
			for i := 0; i < 3; i++ {
				if la.nums[i] != cu.nums[i] {
					if la.nums[i] > cu.nums[i] {
						return 1
					}
					return -1
				}
			}
			return comparePrerelease(la.pre, cu.pre)
		}
	}
	norm := func(s string) string {
		return "go" + strings.TrimPrefix(strings.TrimSpace(s), "v")
	}
	lv, cv := norm(latest), norm(current)
	if version.IsValid(lv) && version.IsValid(cv) {
		return version.Compare(lv, cv)
	}
	return strings.Compare(latest, current)
}

func isOfficialGitHubReleaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Opaque != "" || u.User != nil {
		return false
	}
	if u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") {
		return false
	}
	if !strings.HasPrefix(u.Path, "/MiohalationM/zteplus/releases/") {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func normalizeUpdateMirrorPrefix(prefix string) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return ""
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func officialUpdateCDNURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") {
		return "", false
	}
	const latestPrefix = "/MiohalationM/zteplus/releases/latest/download/"
	if strings.HasPrefix(u.Path, latestPrefix) {
		asset := strings.TrimPrefix(u.Path, latestPrefix)
		if asset != "" && !strings.Contains(asset, "/") && asset != "." && asset != ".." {
			return defaultOfficialUpdateCDNBase + "latest/" + asset, true
		}
		return "", false
	}
	const tagPrefix = "/MiohalationM/zteplus/releases/download/"
	if strings.HasPrefix(u.Path, tagPrefix) {
		rest := strings.TrimPrefix(u.Path, tagPrefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" &&
			parts[0] != "." && parts[0] != ".." && parts[1] != "." && parts[1] != ".." {
			return defaultOfficialUpdateCDNBase + parts[0] + "/" + parts[1], true
		}
	}
	return "", false
}

func buildUpdateMirrorURL(prefix, rawURL string) (string, bool) {
	if prefix == "" {
		return rawURL, true
	}
	if strings.EqualFold(prefix, defaultOfficialUpdateCDNBase) {
		return officialUpdateCDNURL(rawURL)
	}
	return prefix + rawURL, true
}

type mirrorManifestResult struct {
	prefix string
	man    server.UpdateManifest
	sigErr error
	err    error
}

// fetchVerifiedManifestFromMirrors probes deduplicated mirror prefixes with
// staggered concurrency (hedging). Fast-failing or rejected mirrors advance
// immediately to the next prefix in order; stalled mirrors trigger the next
// prefix after updateMirrorHedgeDelay so a single blackholed CDN cannot stall
// update checks. Every mirror response must carry a valid Ed25519
// manifest_signature and a policy-valid package URL.
func (a *App) fetchVerifiedManifestFromMirrors(ctx context.Context, rawURL, pubKeyPath string, prefixes []string, directErr error) (server.UpdateManifest, string, error) {
	mirrorCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()

	resCh := make(chan mirrorManifestResult, len(prefixes))
	launch := func(prefix string) {
		mirrored, ok := buildUpdateMirrorURL(prefix, rawURL)
		if !ok {
			resCh <- mirrorManifestResult{prefix: prefix, err: errors.New("不支持该发布地址的官方加速映射")}
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mbuf bytes.Buffer
			if _, err := a.fetchManifestMirror(mirrorCtx, mirrored, &mbuf); err != nil {
				if a.log != nil && mirrorCtx.Err() == nil {
					a.log.Printf("update: manifest mirror %s fetch failed: %v", prefix, err)
				}
				resCh <- mirrorManifestResult{prefix: prefix, err: err}
				return
			}
			man, err := parseUpdateManifest(mbuf.Bytes())
			if err != nil {
				if a.log != nil {
					a.log.Printf("update: manifest mirror %s parse failed: %v", prefix, err)
				}
				resCh <- mirrorManifestResult{prefix: prefix, err: err}
				return
			}
			if strings.TrimSpace(man.ManifestSignature) == "" {
				sigErr := errors.New("镜像返回的发布清单缺少 Ed25519 签名（manifest_signature）")
				if a.log != nil {
					a.log.Printf("update: manifest mirror %s rejected: missing manifest_signature", prefix)
				}
				resCh <- mirrorManifestResult{prefix: prefix, sigErr: sigErr, err: sigErr}
				return
			}
			if err := verifyManifestSignature(man, pubKeyPath); err != nil {
				if a.log != nil {
					a.log.Printf("update: manifest mirror %s rejected: %v", prefix, err)
				}
				resCh <- mirrorManifestResult{prefix: prefix, sigErr: err, err: err}
				return
			}
			if err := a.validateRemoteURL(man.URL); err != nil {
				if a.log != nil {
					a.log.Printf("update: manifest mirror %s rejected invalid package url: %v", prefix, err)
				}
				resCh <- mirrorManifestResult{prefix: prefix, err: err}
				return
			}
			resCh <- mirrorManifestResult{prefix: prefix, man: man}
		}()
	}

	delay := updateMirrorHedgeDelay
	if delay <= 0 {
		delay = 1500 * time.Millisecond
	}
	var hedgeTimer *time.Timer
	var hedgeCh <-chan time.Time
	stopHedge := func() {
		if hedgeTimer == nil {
			return
		}
		if !hedgeTimer.Stop() {
			select {
			case <-hedgeTimer.C:
			default:
			}
		}
		hedgeCh = nil
	}
	defer stopHedge()
	armHedge := func() {
		if hedgeTimer == nil {
			hedgeTimer = time.NewTimer(delay)
		} else {
			stopHedge()
			hedgeTimer.Reset(delay)
		}
		hedgeCh = hedgeTimer.C
	}

	nextIdx := 0
	inFlight := 0
	startNext := func() {
		if nextIdx >= len(prefixes) || ctx.Err() != nil {
			stopHedge()
			return
		}
		prefix := prefixes[nextIdx]
		nextIdx++
		inFlight++
		launch(prefix)
		if nextIdx < len(prefixes) {
			armHedge()
		} else {
			stopHedge()
		}
	}

	startNext()
	var lastSigErr error
	for inFlight > 0 {
		select {
		case res := <-resCh:
			inFlight--
			if res.err == nil {
				if a.log != nil {
					a.log.Printf("update: manifest verified via mirror %s", res.prefix)
				}
				return res.man, res.prefix, nil
			}
			if res.sigErr != nil {
				lastSigErr = res.sigErr
			}
			if nextIdx < len(prefixes) && ctx.Err() == nil {
				startNext()
			}
		case <-hedgeCh:
			hedgeCh = nil
			if nextIdx < len(prefixes) && ctx.Err() == nil {
				startNext()
			}
		case <-ctx.Done():
			stopHedge()
			cancel()
			if lastSigErr != nil {
				return server.UpdateManifest{}, "", lastSigErr
			}
			return server.UpdateManifest{}, "", directErr
		}
	}
	if lastSigErr != nil {
		return server.UpdateManifest{}, "", lastSigErr
	}
	return server.UpdateManifest{}, "", directErr
}

func hasOfficialUpdateCDN(prefixes []string) string {
	for _, rawPrefix := range prefixes {
		if strings.EqualFold(normalizeUpdateMirrorPrefix(rawPrefix), defaultOfficialUpdateCDNBase) {
			return defaultOfficialUpdateCDNBase
		}
	}
	return ""
}

// fetchVerifiedUpdateManifest fetches and verifies an update manifest. For
// official GitHub Releases URLs, when defaultOfficialUpdateCDNBase is present
// in updateMirrorPrefixes, it tries the official CDN first (requiring a valid
// Ed25519 manifest_signature). If that fails or is unsigned, it falls back to
// the canonical rawURL directly, and finally hedges across any remaining
// mirrors in updateMirrorPrefixes.
func (a *App) fetchVerifiedUpdateManifest(ctx context.Context, rawURL, pubKeyPath string) (server.UpdateManifest, string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if err := a.validateRemoteURL(rawURL); err != nil {
		return server.UpdateManifest{}, "", err
	}

	var triedCDN string
	var cdnSigErr error
	if isOfficialGitHubReleaseURL(rawURL) {
		if cdn := hasOfficialUpdateCDN(updateMirrorPrefixes); cdn != "" {
			if cdnURL, ok := buildUpdateMirrorURL(cdn, rawURL); ok {
				triedCDN = cdn
				var cdnBuf bytes.Buffer
				if _, err := a.fetchManifestMirror(ctx, cdnURL, &cdnBuf); err != nil {
					if ctx.Err() != nil {
						return server.UpdateManifest{}, "", ctx.Err()
					}
					if a.log != nil {
						a.log.Printf("update: official CDN manifest %s fetch failed: %v", cdn, err)
					}
				} else {
					man, err := parseUpdateManifest(cdnBuf.Bytes())
					if err != nil {
						if a.log != nil {
							a.log.Printf("update: official CDN manifest %s parse failed: %v", cdn, err)
						}
					} else if strings.TrimSpace(man.ManifestSignature) == "" {
						cdnSigErr = errors.New("官方加速返回的发布清单缺少 Ed25519 签名（manifest_signature）")
						if a.log != nil {
							a.log.Printf("update: official CDN manifest %s rejected: missing manifest_signature", cdn)
						}
					} else if err := verifyManifestSignature(man, pubKeyPath); err != nil {
						cdnSigErr = err
						if a.log != nil {
							a.log.Printf("update: official CDN manifest %s rejected: %v", cdn, err)
						}
					} else if err := a.validateRemoteURL(man.URL); err != nil {
						if a.log != nil {
							a.log.Printf("update: official CDN manifest %s rejected invalid package url: %v", cdn, err)
						}
					} else {
						if a.log != nil {
							a.log.Printf("update: manifest verified via mirror %s", cdn)
						}
						return man, cdn, nil
					}
				}
			}
		}
	}

	var buf bytes.Buffer
	_, directErr := a.fetchManifestCanonical(ctx, rawURL, &buf)
	if directErr == nil {
		man, err := parseUpdateManifest(buf.Bytes())
		if err != nil {
			return server.UpdateManifest{}, "", err
		}
		if err := verifyManifestSignature(man, pubKeyPath); err != nil {
			return server.UpdateManifest{}, "", err
		}
		if err := a.validateRemoteURL(man.URL); err != nil {
			return server.UpdateManifest{}, "", fmt.Errorf("发布清单安装包地址无效: %w", err)
		}
		return man, "", nil
	}

	if errors.Is(directErr, errFeedPolicy) || ctx.Err() != nil || !isOfficialGitHubReleaseURL(rawURL) {
		return server.UpdateManifest{}, "", directErr
	}

	seen := make(map[string]bool, len(updateMirrorPrefixes))
	prefixes := make([]string, 0, len(updateMirrorPrefixes))
	for _, rawPrefix := range updateMirrorPrefixes {
		prefix := normalizeUpdateMirrorPrefix(rawPrefix)
		if prefix == "" || seen[prefix] || (triedCDN != "" && strings.EqualFold(prefix, triedCDN)) {
			continue
		}
		seen[prefix] = true
		prefixes = append(prefixes, prefix)
	}
	if len(prefixes) == 0 {
		if cdnSigErr != nil {
			return server.UpdateManifest{}, "", cdnSigErr
		}
		return server.UpdateManifest{}, "", directErr
	}
	return a.fetchVerifiedManifestFromMirrors(ctx, rawURL, pubKeyPath, prefixes, directErr)
}

type updateMirrorCandidate struct {
	url    string
	mirror string // empty for canonical direct/proxy origin
}

// fetchUpdatePackageWithMirrors downloads targetURL into dst. Mirror fallback
// is enabled ONLY for official GitHub Releases URLs with a valid 64-hex
// expectedSHA, resetting dst before each retry and rejecting any mirror payload
// whose SHA-256 does not match expectedSHA.
func (a *App) fetchUpdatePackageWithMirrors(ctx context.Context, targetURL, expectedSHA, preferredMirror string, dst *os.File) (int64, error) {
	return a.fetchUpdatePackageWithMirrorsAndMeta(ctx, targetURL, expectedSHA, preferredMirror, maxSelfUpdatePackage, 0, dst)
}

func (a *App) fetchUpdatePackageWithMirrorsAndLimit(ctx context.Context, targetURL, expectedSHA, preferredMirror string, limit int64, dst *os.File) (int64, error) {
	return a.fetchUpdatePackageWithMirrorsAndMeta(ctx, targetURL, expectedSHA, preferredMirror, limit, 0, dst)
}

func (a *App) fetchUpdatePackageWithMirrorsAndMeta(ctx context.Context, targetURL, expectedSHA, preferredMirror string, limit, manifestSize int64, dst *os.File) (int64, error) {
	targetURL = strings.TrimSpace(targetURL)
	expectedSHA = strings.ToLower(strings.TrimSpace(expectedSHA))
	preferredMirror = normalizeUpdateMirrorPrefix(preferredMirror)
	hooks := server.UpdateProgressFromContext(ctx)

	var candidates []updateMirrorCandidate
	seen := make(map[string]bool, len(updateMirrorPrefixes)+2)
	addCandidate := func(mirror string) {
		u, ok := buildUpdateMirrorURL(mirror, targetURL)
		if !ok || seen[u] {
			return
		}
		seen[u] = true
		candidates = append(candidates, updateMirrorCandidate{url: u, mirror: mirror})
	}

	if isOfficialGitHubReleaseURL(targetURL) && isSHA256Hex(expectedSHA) {
		if preferredMirror != "" {
			addCandidate(preferredMirror)
		}
		if cdn := hasOfficialUpdateCDN(updateMirrorPrefixes); cdn != "" {
			addCandidate(cdn)
		}
		addCandidate("")
		for _, rawPrefix := range updateMirrorPrefixes {
			if prefix := normalizeUpdateMirrorPrefix(rawPrefix); prefix != "" {
				addCandidate(prefix)
			}
		}
	} else {
		addCandidate("")
	}

	var (
		directErr      error
		lastCorruptErr error
		lastErr        error
	)
	for i, cand := range candidates {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return 0, context.Canceled
			}
			break
		}
		if i > 0 {
			if !resetRemoteWriter(dst) {
				return 0, errors.New("无法重置升级包暂存文件")
			}
		}
		if hooks.MarkByteAt != nil {
			hooks.MarkByteAt(time.Time{})
		}
		if hooks.Update != nil {
			label := updateMirrorLabel(cand.mirror)
			hooks.Update(func(p *server.UpdateProgress) {
				p.Active = true
				p.Phase = "downloading"
				p.Source = label
				p.DownloadedBytes = 0
				p.TotalBytes = manifestSize
				p.SpeedBps = 0
				p.StalledSec = 0
			})
		}
		n, err := a.fetchPackageCandidateWithMeta(ctx, cand, limit, manifestSize, dst)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return 0, context.Canceled
			}
			lastErr = err
			if cand.mirror == "" {
				directErr = err
				if errors.Is(err, errFeedPolicy) {
					return 0, err
				}
			} else if a.log != nil {
				a.log.Printf("update: package mirror %s fetch failed: %v", cand.mirror, err)
			}
			continue
		}
		if n <= 0 {
			if cand.mirror != "" {
				lastErr = errors.New("安装包为空")
				if a.log != nil {
					a.log.Printf("update: package mirror %s returned empty body; trying next source", cand.mirror)
				}
				continue
			}
			return 0, nil
		}
		if expectedSHA != "" {
			if err := dst.Sync(); err != nil {
				return 0, err
			}
			gotSHA, err := util.SHA256File(dst.Name())
			if err != nil {
				return 0, err
			}
			if !strings.EqualFold(gotSHA, expectedSHA) {
				mismatchErr := errors.New("升级包 SHA-256 与预期不一致")
				if cand.mirror != "" {
					lastCorruptErr = mismatchErr
					lastErr = mismatchErr
					if a.log != nil {
						a.log.Printf("update: package mirror %s sha256 mismatch (got %s, want %s); trying next source", cand.mirror, gotSHA, expectedSHA)
					}
					continue
				}
				return 0, mismatchErr
			}
		}
		if cand.mirror != "" && a.log != nil {
			a.log.Printf("update: package verified via mirror %s (%d bytes)", cand.mirror, n)
		}
		return n, nil
	}

	if lastCorruptErr != nil {
		return 0, lastCorruptErr
	}
	if directErr != nil {
		return 0, directErr
	}
	if lastErr != nil {
		return 0, lastErr
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("下载失败，请检查路由器联网、DNS、时间及 HTTPS 证书")
}

// CheckUpdate only downloads a small manifest document; it never downloads or
// applies a package. It tags the request with a monotonic generation token so
// disabling online updates or switching update source cancels it and prevents
// late responses from overwriting LastCheck (P1·09).
func (a *App) CheckUpdate(ctx context.Context, manifestURL string) (server.UpdateCheck, error) {
	cfg := a.store.Get()
	if !cfg.Update.OnlineEnabledOrDefault() {
		return server.UpdateCheck{}, errors.New("已关闭在线更新，请先开启「启用在线更新」或使用本地离线升级包")
	}
	rawURL := strings.TrimSpace(manifestURL)
	if rawURL == "" {
		rawURL = cfg.Update.EffectiveManifestURL()
	}

	checkCtx, cancel := context.WithCancel(ctx)
	a.updateMu.Lock()
	a.updateCheckGen++
	gen := a.updateCheckGen
	if a.updateCheckCancel != nil {
		a.updateCheckCancel()
	}
	a.updateCheckCancel = cancel
	a.updateMu.Unlock()
	defer func() {
		cancel()
		a.updateMu.Lock()
		if a.updateCheckGen == gen {
			a.updateCheckCancel = nil
		}
		a.updateMu.Unlock()
	}()

	man, _, err := a.fetchVerifiedUpdateManifest(checkCtx, rawURL, a.updatePublicKeyPath(cfg))
	if err != nil {
		a.updateMu.Lock()
		if a.updateCheckGen == gen && a.store.Get().Update.OnlineEnabledOrDefault() {
			a.updateLastCheckErr = err.Error()
		}
		a.updateMu.Unlock()
		return server.UpdateCheck{}, err
	}
	curVer := currentReleaseVersion()
	cmp := compareReleaseVersions(man.Version, curVer)
	check := server.UpdateCheck{
		CurrentVersion: curVer, CurrentBuild: buildStamp,
		ManifestURL: rawURL, LatestVersion: man.Version, LatestBuild: man.Build,
		PublishedAt: man.PublishedAt, Notes: sanitizeUpdateNotes(man.Notes), URL: man.URL, SHA256: man.SHA256,
		Size: man.Size, Signature: man.Signature, HasUpdate: cmp > 0, Comparison: cmp,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
	a.updateMu.Lock()
	if a.updateCheckGen != gen || !a.store.Get().Update.OnlineEnabledOrDefault() {
		a.updateMu.Unlock()
		return server.UpdateCheck{}, errors.New("更新检查已取消或配置已变更")
	}
	cp := check
	a.updateLastCheck = &cp
	a.updateLastCheckErr = ""
	a.updateMu.Unlock()
	return check, nil
}

// elfBinarySHA256 streams path and computes both the raw ELF SHA-256 (with any
// embedded ZTEPSIG1 signature trailer stripped) and the full file SHA-256.
func elfBinarySHA256(path string) (rawELFSHA, fullSHA string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	size := st.Size()
	if !st.Mode().IsRegular() || size <= 0 {
		return "", "", errors.New("二进制文件无效")
	}
	hasTrailer := false
	if size > embeddedSigTrailerLen {
		trailer := make([]byte, embeddedSigTrailerLen)
		if _, rerr := f.ReadAt(trailer, size-embeddedSigTrailerLen); rerr == nil &&
			bytes.Equal(trailer[:8], embeddedSigMagic) &&
			bytes.Equal(trailer[embeddedSigTrailerLen-8:], embeddedSigMagic) {
			hasTrailer = true
		}
	}
	h := sha256.New()
	if hasTrailer {
		if _, err := io.CopyN(h, f, size-embeddedSigTrailerLen); err != nil {
			return "", "", err
		}
		rawELFSHA = hex.EncodeToString(h.Sum(nil))
		if _, err := io.Copy(h, f); err != nil {
			return "", "", err
		}
		fullSHA = hex.EncodeToString(h.Sum(nil))
		return rawELFSHA, fullSHA, nil
	}
	if _, err := io.Copy(h, f); err != nil {
		return "", "", err
	}
	fullSHA = hex.EncodeToString(h.Sum(nil))
	return fullSHA, fullSHA, nil
}

func (a *App) cleanupPendingUpdate(now time.Time) {
	a.cleanupPendingUpdateToken("", now)
}

func (a *App) cleanupPendingUpdateToken(token string, now time.Time) {
	a.updateMu.Lock()
	var stalePkg, staleBin string
	if p := a.updatePending; p != nil && (token == "" || p.token == token) && !now.Before(p.expires) {
		if p.timer != nil {
			p.timer.Stop()
		}
		stalePkg, staleBin = p.pkgPath, p.binPath
		a.updatePending = nil
	}
	a.updateMu.Unlock()
	if stalePkg != "" {
		_ = os.Remove(stalePkg)
	}
	if staleBin != "" {
		_ = os.Remove(staleBin)
	}
}

func validateUpdateBinary(path string) (string, int64, error) {
	st, ok := regularFile(path)
	if !ok || st.Size() <= 0 || st.Size() > maxSelfUpdateBinary {
		return "", 0, errors.New("解压后的二进制大小无效")
	}
	sum, err := util.SHA256File(path)
	if err != nil {
		return "", 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	info, err := InspectELF(f, st.Size())
	_ = f.Close()
	if err != nil {
		return "", 0, err
	}
	if err := StaticAArch64(info); err != nil {
		return "", 0, err
	}
	if info.Machine != 183 || info.InterpCount != 0 {
		return "", 0, errors.New("升级包不是静态 aarch64 ELF")
	}
	return sum, st.Size(), nil
}

// parseUpdateBinaryVersion extracts the semver version and optional build stamp
// from `zteplus --version` output, e.g.:
//
//	"zteplus 0.5.0 (1693e75) api=v1 firmware>=V1.0.0.4B8.8000"
func parseUpdateBinaryVersion(raw string) (ver, build string) {
	line := strings.TrimSpace(raw)
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = strings.TrimSpace(line[:nl])
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "zteplus" {
		return "", ""
	}
	cand := strings.TrimPrefix(strings.TrimSpace(fields[1]), "v")
	if _, ok := parseSemver(cand); !ok {
		return "", ""
	}
	ver = cand
	if len(fields) >= 3 && strings.HasPrefix(fields[2], "(") && strings.HasSuffix(fields[2], ")") {
		commit := strings.TrimSpace(fields[2][1 : len(fields[2])-1])
		if commit != "" && len(commit) <= 64 && !strings.ContainsAny(commit, " \t\r\n") {
			build = ver + "+" + commit
		}
	}
	return ver, build
}

// extractUpdateBinaryVersion safely probes `binPath --version` on matching
// linux/arm64 hosts (e.g. live BE5100) ONLY after Ed25519 signature verification
// succeeds. Non-matching architectures and dummy test ELFs fall back cleanly to "".
func extractUpdateBinaryVersion(ctx context.Context, binPath string) (string, string) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		return "", ""
	}
	return runUpdateBinaryVersion(ctx, binPath)
}

// probeSignedBinaryVersion is the package-internal hook used by PreviewUpdate
// exclusively for cryptographically verified (signed == true) binaries.
var probeSignedBinaryVersion = extractUpdateBinaryVersion

// extractStaticUpdateBinaryVersion reads embedded Go build metadata without
// ever setting executable permissions or executing binPath.
func extractStaticUpdateBinaryVersion(binPath string) (string, string) {
	bi, err := buildinfo.ReadFile(binPath)
	if err != nil || bi == nil {
		return "", ""
	}
	return parseBuildInfoVersion(bi)
}

func parseBuildInfoVersion(bi *debug.BuildInfo) (ver, build string) {
	if bi == nil {
		return "", ""
	}
	if v := strings.TrimPrefix(strings.TrimSpace(bi.Main.Version), "v"); v != "" && v != "(devel)" {
		if _, ok := parseSemver(v); ok {
			ver = v
		}
	}
	var commit string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev := strings.TrimSpace(s.Value)
			if len(rev) > 7 {
				rev = rev[:7]
			}
			if rev != "" && len(rev) <= 64 && !strings.ContainsAny(rev, " \t\r\n") {
				commit = rev
			}
		case "-ldflags":
			ldVer, ldCommit := parseLDFlagsVersion(s.Value)
			if ver == "" && ldVer != "" {
				ver = ldVer
			}
			if commit == "" && ldCommit != "" {
				commit = ldCommit
			}
		}
	}
	switch {
	case ver != "" && commit != "":
		build = ver + "+" + commit
	case commit != "":
		build = commit
	}
	return ver, build
}

func parseLDFlagsVersion(raw string) (ver, commit string) {
	fields := strings.Fields(raw)
	for i := 0; i < len(fields); i++ {
		arg := strings.Trim(fields[i], `"'`)
		var assign string
		if arg == "-X" && i+1 < len(fields) {
			i++
			assign = strings.Trim(fields[i], `"'`)
		} else if strings.HasPrefix(arg, "-X=") {
			assign = strings.Trim(strings.TrimPrefix(arg, "-X="), `"'`)
		} else {
			continue
		}
		k, v, ok := strings.Cut(assign, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "main.buildVersion":
			cand := strings.TrimPrefix(v, "v")
			if _, ok := parseSemver(cand); ok {
				ver = cand
			}
		case "main.buildCommit":
			if v != "" && len(v) <= 64 && !strings.ContainsAny(v, " \t\r\n") {
				commit = v
			}
		}
	}
	return ver, commit
}

func runUpdateBinaryVersion(ctx context.Context, binPath string) (string, string) {
	if err := os.Chmod(binPath, 0o700); err != nil {
		return "", ""
	}
	defer func() { _ = os.Chmod(binPath, 0o600) }()
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, binPath, "--version")
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Env = []string{"PATH=/bin:/usr/bin"}
	var out bytes.Buffer
	cmd.Stdout = &boundedWriter{w: &out, remaining: 4096}
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", ""
	}
	return parseUpdateBinaryVersion(out.String())
}

func (a *App) PreviewUpdate(ctx context.Context, req server.UpdatePreviewRequest) (outcomeValue server.UpdatePreview, outcomeErr error) {
	defer func() { a.recordOutcome("ota.preview", outcomeErr) }()
	cfg := a.store.Get()
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	release, ok := a.TryPackageWork()
	if !ok {
		return server.UpdatePreview{}, errPackageBusy
	}
	defer release()
	now := time.Now()
	a.cleanupPendingUpdate(now)
	tmpDir := filepath.Join(cfg.RuntimeDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return server.UpdatePreview{}, err
	}

	var pkgPath, binPath string
	var expectedSHA, sigText, versionStr, build, publishedAt, notes, manifestURL, source string
	var manifestSize int64
	manifestVerified := false
	success := false
	defer func() {
		if success {
			return
		}
		if pkgPath != "" {
			_ = os.Remove(pkgPath)
		}
		if binPath != "" {
			_ = os.Remove(binPath)
		}
	}()

	switch req.Action {
	case "", "upload":
		if len(req.Data) == 0 {
			return server.UpdatePreview{}, errors.New("请选择非空的 zteplus.xz 升级包")
		}
		if int64(len(req.Data)) > maxSelfUpdatePackage {
			return server.UpdatePreview{}, errors.New("升级包超过 5 MiB 限制")
		}
		if err := a.checkUpdateTmpfsSpace(cfg.RuntimeDir, int64(len(req.Data))+estDecompressedUpdateBytes(int64(len(req.Data)))); err != nil {
			return server.UpdatePreview{}, err
		}
		f, err := os.CreateTemp(tmpDir, "update-pkg-*.xz")
		if err != nil {
			return server.UpdatePreview{}, err
		}
		pkgPath = f.Name()
		if _, err := f.Write(req.Data); err != nil {
			_ = f.Close()
			return server.UpdatePreview{}, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return server.UpdatePreview{}, err
		}
		if err := f.Close(); err != nil {
			return server.UpdatePreview{}, err
		}
		expectedSHA = strings.ToLower(strings.TrimSpace(req.SHA256))
		sigText = req.Signature
		versionStr = strings.TrimSpace(req.Version)
		build = strings.TrimSpace(req.Build)
		publishedAt = strings.TrimSpace(req.PublishedAt)
		notes = sanitizeUpdateNotes(req.Notes)
		source = "upload"
	case "fetch":
		if !cfg.Update.OnlineEnabledOrDefault() {
			return server.UpdatePreview{}, errors.New("已关闭在线更新，请先开启「启用在线更新」或使用本地离线升级包")
		}
		hooks := server.UpdateProgressFromContext(ctx)
		rawManifest := strings.TrimSpace(req.ManifestURL)
		if rawManifest == "" {
			rawManifest = cfg.Update.EffectiveManifestURL()
		}
		targetURL := strings.TrimSpace(req.URL)
		preferredMirror := ""
		if targetURL == "" {
			if rawManifest == "" {
				return server.UpdatePreview{}, errors.New("缺少发布清单或安装包地址")
			}
			if hooks.Update != nil {
				hooks.Update(func(p *server.UpdateProgress) {
					p.Active = true
					p.Phase = "manifest"
					p.Source = ""
					p.DownloadedBytes = 0
					p.TotalBytes = 0
					p.SpeedBps = 0
					p.StalledSec = 0
				})
			}
			man, usedMirror, err := a.fetchVerifiedUpdateManifest(ctx, rawManifest, a.updatePublicKeyPath(cfg))
			if err != nil {
				if errors.Is(ctx.Err(), context.Canceled) {
					return server.UpdatePreview{}, context.Canceled
				}
				return server.UpdatePreview{}, err
			}
			preferredMirror = usedMirror
			manifestVerified = strings.TrimSpace(man.ManifestSignature) != ""
			if s := strings.ToLower(strings.TrimSpace(req.SHA256)); s != "" && s != man.SHA256 {
				return server.UpdatePreview{}, errors.New("预期 SHA-256 与发布清单不一致")
			}
			targetURL = man.URL
			expectedSHA = man.SHA256
			manifestSize = man.Size
			sigText = req.Signature
			if strings.TrimSpace(sigText) == "" {
				sigText = man.Signature
			}
			versionStr = strings.TrimSpace(req.Version)
			if versionStr == "" {
				versionStr = man.Version
			}
			build = firstNonEmpty(strings.TrimSpace(req.Build), man.Build)
			publishedAt = firstNonEmpty(strings.TrimSpace(req.PublishedAt), man.PublishedAt)
			notes = sanitizeUpdateNotes(firstNonEmpty(req.Notes, man.Notes))
			manifestURL = rawManifest
		} else {
			if !isSHA256Hex(strings.ToLower(strings.TrimSpace(req.SHA256))) {
				return server.UpdatePreview{}, errors.New("直接拉取安装包必须提供 64 位预期 SHA-256")
			}
			expectedSHA = strings.ToLower(strings.TrimSpace(req.SHA256))
			sigText = req.Signature
			versionStr = strings.TrimSpace(req.Version)
			build = strings.TrimSpace(req.Build)
			publishedAt = strings.TrimSpace(req.PublishedAt)
			notes = sanitizeUpdateNotes(req.Notes)
			manifestURL = strings.TrimSpace(req.ManifestURL)
		}
		if err := a.validateRemoteURL(targetURL); err != nil {
			return server.UpdatePreview{}, err
		}
		pkgEst := manifestSize
		if pkgEst <= 0 {
			pkgEst = maxSelfUpdatePackage
		}
		if err := a.checkUpdateTmpfsSpace(cfg.RuntimeDir, pkgEst); err != nil {
			return server.UpdatePreview{}, err
		}
		fileName := "zteplus.xz"
		if u, err := url.Parse(targetURL); err == nil {
			if base := path.Base(u.Path); base != "" && base != "." && base != "/" {
				fileName = base
			}
		}
		if hooks.Update != nil {
			hooks.Update(func(p *server.UpdateProgress) {
				p.Active = true
				p.Phase = "downloading"
				p.FileName = fileName
				p.DownloadedBytes = 0
				p.TotalBytes = manifestSize
				p.SpeedBps = 0
				p.StalledSec = 0
			})
		}
		f, err := os.CreateTemp(tmpDir, "update-pkg-*.xz")
		if err != nil {
			return server.UpdatePreview{}, err
		}
		pkgPath = f.Name()
		n, err := a.fetchUpdatePackageWithMirrorsAndMeta(ctx, targetURL, expectedSHA, preferredMirror, maxSelfUpdatePackage, manifestSize, f)
		if err != nil {
			_ = f.Close()
			return server.UpdatePreview{}, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return server.UpdatePreview{}, err
		}
		if err := f.Close(); err != nil {
			return server.UpdatePreview{}, err
		}
		if n <= 0 {
			return server.UpdatePreview{}, errors.New("安装包为空")
		}
		if n > maxSelfUpdatePackage {
			return server.UpdatePreview{}, errors.New("升级包超过 5 MiB 限制")
		}
		if hooks.BeforeVerify != nil {
			if err := hooks.BeforeVerify(); err != nil {
				return server.UpdatePreview{}, err
			}
		}
		if hooks.MarkByteAt != nil {
			hooks.MarkByteAt(time.Time{})
		}
		if hooks.Update != nil {
			hooks.Update(func(p *server.UpdateProgress) {
				p.Active = true
				p.Phase = "verifying"
				p.DownloadedBytes = n
				p.TotalBytes = n
				p.SpeedBps = 0
				p.StalledSec = 0
			})
		}
		source = "fetch"
	default:
		return server.UpdatePreview{}, errors.New("未知预览来源")
	}

	if manifestSize > 0 {
		if st, ok := regularFile(pkgPath); !ok || st.Size() != manifestSize {
			return server.UpdatePreview{}, errors.New("安装包大小与发布清单不一致")
		}
	}
	if expectedSHA != "" && !isSHA256Hex(expectedSHA) {
		return server.UpdatePreview{}, errors.New("预期 SHA-256 必须为 64 位十六进制")
	}
	st, ok := regularFile(pkgPath)
	if !ok || st.Size() <= 0 || st.Size() > maxSelfUpdatePackage {
		return server.UpdatePreview{}, errors.New("升级包大小超过 5 MiB 或为空")
	}
	pkgSHA, err := util.SHA256File(pkgPath)
	if err != nil {
		return server.UpdatePreview{}, err
	}
	if expectedSHA != "" && !strings.EqualFold(pkgSHA, expectedSHA) {
		return server.UpdatePreview{}, errors.New("升级包 SHA-256 与预期不一致")
	}
	expectedSHA = pkgSHA
	if err := validateXZCRC32Header(pkgPath); err != nil {
		return server.UpdatePreview{}, err
	}
	if err := a.checkUpdateTmpfsSpace(cfg.RuntimeDir, estDecompressedUpdateBytes(st.Size())); err != nil {
		return server.UpdatePreview{}, err
	}

	bf, err := os.CreateTemp(tmpDir, "update-bin-*.elf")
	if err != nil {
		return server.UpdatePreview{}, err
	}
	binPath = bf.Name()
	lw := &boundedWriter{w: bf, remaining: maxSelfUpdateBinary}
	derr := a.updateDecompressor().Decompress(ctx, pkgPath, lw)
	cerr := bf.Close()
	if lw.exceeded {
		return server.UpdatePreview{}, errors.New("解压后超过 24 MiB 限制，已拒绝压缩炸弹")
	}
	if derr != nil {
		return server.UpdatePreview{}, fmt.Errorf("升级包解压失败: %w", derr)
	}
	if cerr != nil {
		return server.UpdatePreview{}, cerr
	}
	binSHA, binSize, err := validateUpdateBinary(binPath)
	if err != nil {
		return server.UpdatePreview{}, err
	}
	binELFSHA, _, err := elfBinarySHA256(binPath)
	if err != nil {
		return server.UpdatePreview{}, err
	}

	keyPath := a.updatePublicKeyPath(cfg)
	signed, sigState, err := verifyUpdateSignature(cfg, pkgPath, binPath, sigText, keyPath)
	if err != nil {
		return server.UpdatePreview{}, err
	}
	if !signed && manifestVerified {
		signed = true
		sigState = "verified"
	}
	if versionStr == "" || build == "" {
		if signed {
			// Only execute --version on binaries whose Ed25519 signature was
			// verified against the configured trusted public key.
			if v, b := probeSignedBinaryVersion(ctx, binPath); v != "" || b != "" {
				if versionStr == "" {
					versionStr = v
				}
				if build == "" {
					build = b
				}
			}
		}
		// Zero-exec static metadata extraction (sole path for unsigned uploads):
		// never chmod +x or execute an unverified binary during preview.
		if versionStr == "" || build == "" {
			if v, b := extractStaticUpdateBinaryVersion(binPath); v != "" || b != "" {
				if versionStr == "" {
					versionStr = v
				}
				if build == "" {
					build = b
				}
			}
		}
	}

	directMode := a.isDirectELFMode()
	if directMode && binPath != "" {
		// In Direct-ELF mode, applyUpdateDirectELFLocked decompresses pkgPath
		// straight to flash, so drop the temporary ELF to keep 32 MiB tmpfs lean.
		_ = os.Remove(binPath)
		binPath = ""
	}
	curPath := a.updatePackagePath()
	if directMode {
		curPath = a.directELFPath()
	}
	oldSize, oldExists := int64(0), false
	if oldStat, ok := regularFile(curPath); ok {
		oldSize, oldExists = oldStat.Size(), true
	}
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return server.UpdatePreview{}, fmt.Errorf("无法读取扩展存储区可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	var freeAfter int64
	inPlace := false
	if directMode {
		need := directUpdatePeakFlashBytes(binSize, oldExists)
		if free < floor || free-need < floor {
			return server.UpdatePreview{}, a.formatUpdateSpaceError(free, need, floor)
		}
		freeAfter = free - need
	} else {
		stalePrevBytes := a.reclaimableUpdateBackupBytes(false)
		plan := planCompressedUpdateSpace(free, floor, st.Size(), oldSize, stalePrevBytes, oldExists)
		if plan.mode == "insufficient" {
			return server.UpdatePreview{}, a.formatUpdateSpaceError(free, plan.need, floor)
		}
		freeAfter = plan.freeAfter
		inPlace = plan.inPlace
	}

	token, err := util.RandomToken(24)
	if err != nil {
		return server.UpdatePreview{}, err
	}
	ttl := a.updatePreviewTTL()
	expires := now.Add(ttl)
	cleanupAfter := ttl + time.Second
	if ttl < time.Second {
		cleanupAfter = ttl + 20*time.Millisecond
	}
	a.updateMu.Lock()
	oldPending := a.updatePending
	if oldPending != nil && oldPending.timer != nil {
		oldPending.timer.Stop()
	}
	pendingEntry := &updatePending{
		token: token, expires: expires, pkgPath: pkgPath, binPath: binPath,
		sha256: pkgSHA, binSHA256: binSHA, binELFSHA256: binELFSHA, size: st.Size(), binSize: binSize,
		version: versionStr, build: build, publishedAt: publishedAt, notes: notes,
		source: source, manifestURL: manifestURL, signed: signed, signatureState: sigState,
		inPlace: inPlace,
	}
	pendingEntry.timer = time.AfterFunc(cleanupAfter, func() {
		a.cleanupPendingUpdateToken(token, time.Now())
	})
	a.updatePending = pendingEntry
	a.updateMu.Unlock()
	if oldPending != nil && oldPending.pkgPath != pkgPath {
		_ = os.Remove(oldPending.pkgPath)
		if oldPending.binPath != "" {
			_ = os.Remove(oldPending.binPath)
		}
	}
	preview := server.UpdatePreview{
		Source: source, Confirm: token, ExpiresAt: expires.UTC().Format(time.RFC3339),
		Version: versionStr, Build: build, PublishedAt: publishedAt, Notes: notes,
		PackageSHA256: pkgSHA, PackageSize: st.Size(), BinarySHA256: binSHA, BinarySize: binSize,
		Signed: signed, SignatureState: sigState, ManifestURL: manifestURL,
		PluginFreeBytes: free, PluginFreeAfter: freeAfter, PluginFloorBytes: floor,
		CurrentPackageSize: oldSize,
	}
	if oldExists {
		if s, err := util.SHA256File(curPath); err == nil {
			preview.CurrentPackageSHA = s
		}
	}
	success = true
	return preview, nil
}

func (a *App) ApplyUpdate(ctx context.Context, confirm string) (outcomeValue server.UpdateResult, outcomeErr error) {
	finishEvent := a.beginOperation("ota.apply", "update")
	defer func() { finishEvent(outcomeErr) }()
	unlockMaintenance, lockErr := a.beginPackageMaintenance()
	if lockErr != nil {
		return server.UpdateResult{}, lockErr
	}
	defer unlockMaintenance()
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	release, ok := a.TryPackageWork()
	if !ok {
		return server.UpdateResult{}, errPackageBusy
	}
	defer release()
	now := time.Now()
	a.updateMu.Lock()
	p := a.updatePending
	a.updateMu.Unlock()
	if p == nil || strings.TrimSpace(confirm) == "" || p.token != confirm || now.After(p.expires) {
		return server.UpdateResult{}, errors.New("预览已失效，请重新校验升级包")
	}
	directMode := a.isDirectELFMode()
	if !regularFileExists(p.pkgPath) || (!directMode && !regularFileExists(p.binPath)) {
		return server.UpdateResult{}, errors.New("暂存升级包缺失，请重新预览")
	}
	actual, err := util.SHA256File(p.pkgPath)
	if err != nil || !strings.EqualFold(actual, p.sha256) {
		return server.UpdateResult{}, errors.New("暂存升级包 SHA-256 校验失败")
	}
	if p.binPath != "" {
		binActual, err := util.SHA256File(p.binPath)
		if err != nil || !strings.EqualFold(binActual, p.binSHA256) {
			return server.UpdateResult{}, errors.New("暂存二进制 SHA-256 校验失败")
		}
	} else if !directMode {
		return server.UpdateResult{}, errors.New("暂存二进制缺失，请重新预览")
	}
	// Serialize flash publication with any plugin transaction that already
	// passed its readiness checks. Hold until the restart gate is latched.
	a.pluginHost.mu.Lock()
	defer a.pluginHost.mu.Unlock()
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	if a.updatePending != p {
		return server.UpdateResult{}, errors.New("预览已失效，请重新校验升级包")
	}
	cfg := a.store.Get()
	if a.isDirectELFMode() {
		return a.applyUpdateDirectELFLocked(ctx, cfg, p, now)
	}
	pkgPath, shaPath := a.updatePackagePath(), a.updateSHAFile()
	backupPath, backupSHAPath := a.updateBackupPath(), a.updateBackupSHAFile()
	oldPkgBytes, oldExists := []byte(nil), false
	if st, ok := regularFile(pkgPath); ok {
		if st.Size() > maxSelfUpdatePackage {
			return server.UpdateResult{}, errors.New("当前升级包大小异常")
		}
		oldPkgBytes, err = os.ReadFile(pkgPath)
		if err != nil {
			return server.UpdateResult{}, err
		}
		oldExists = true
	}
	oldSHABytes, oldSHAErr := os.ReadFile(shaPath)
	oldState, stateExists, err := a.readUpdateStateDisk()
	if err != nil {
		return server.UpdateResult{}, err
	}
	if err := a.checkUpdateTmpfsSpace(cfg.RuntimeDir, 0); err != nil {
		return server.UpdateResult{}, err
	}
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return server.UpdateResult{}, fmt.Errorf("无法读取扩展存储区可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	oldSize := int64(len(oldPkgBytes))
	stalePrevBytes := a.reclaimableUpdateBackupBytes(false)
	plan := planCompressedUpdateSpace(free, floor, p.size, oldSize, stalePrevBytes, oldExists)
	if plan.mode == "dual_reclaim_prev" {
		_ = a.reclaimUpdateBackupLocked()
		free, err = a.flashFree(a.binDir)
		if err != nil {
			return server.UpdateResult{}, fmt.Errorf("无法读取扩展存储区可用空间: %w", err)
		}
		plan = planCompressedUpdateSpace(free, floor, p.size, oldSize, 0, oldExists)
	}
	if plan.mode == "in_place" {
		return a.applyUpdateInPlaceLocked(cfg, p, now, pkgPath, shaPath, oldPkgBytes, oldSHABytes, oldSHAErr, oldState, floor)
	}
	if plan.mode == "insufficient" {
		return server.UpdateResult{}, a.formatUpdateSpaceError(free, plan.need, floor)
	}
	need := plan.need

	oldSHA := ""
	if oldExists {
		oldSHA = util.SHA256Hex(oldPkgBytes)
		if err := backupPackageAtomicChecked(pkgPath, backupPath, oldPkgBytes, func() error {
			copyNeed := need + int64(len(oldPkgBytes))
			if free < floor || free-copyNeed < floor {
				return a.formatUpdateSpaceError(free, copyNeed, floor)
			}
			return nil
		}); err != nil {
			return server.UpdateResult{}, err
		}
		if err := util.AtomicWriteFile(backupSHAPath, []byte(oldSHA+"  zteplus.xz.prev\n"), 0o644); err != nil {
			return server.UpdateResult{}, err
		}
	} else {
		_ = os.Remove(backupPath)
		_ = os.Remove(backupSHAPath)
	}
	nextState := server.UpdateState{
		Pending: true, PreviousSHA256: oldSHA, PreviousVersion: currentReleaseVersion(),
		TargetSHA256: p.sha256, TargetVersion: p.version,
		AppliedAt: now.UTC().Format(time.RFC3339), BootAttempts: 0,
		LastRollbackReason: oldState.LastRollbackReason,
	}
	if nextState.TargetVersion == "" {
		nextState.TargetVersion = "未知版本"
	}
	nextDiskState := updateStateDisk{
		UpdateState:     nextState,
		TargetELFSHA256: p.binELFSHA256,
	}
	if err := a.writeUpdateStateDisk(nextDiskState); err != nil {
		return server.UpdateResult{}, err
	}
	a.updatePendingFlag.Store(true)
	restore := func() {
		if oldExists {
			_ = backupPackageAtomic(backupPath, pkgPath, oldPkgBytes)
			if oldSHAErr == nil {
				_ = util.AtomicWriteFile(shaPath, oldSHABytes, 0o644)
			} else {
				_ = os.Remove(shaPath)
			}
		} else {
			_ = os.Remove(pkgPath)
			_ = os.Remove(shaPath)
		}
		if stateExists {
			_ = a.writeUpdateStateDisk(oldState)
			a.updatePendingFlag.Store(oldState.Pending)
		} else {
			_ = os.Remove(a.updateStatePath())
			a.updatePendingFlag.Store(false)
		}
	}
	if err := writeUpdatePackageFile(pkgPath, p.pkgPath, maxSelfUpdatePackage, 0o644); err != nil {
		restore()
		return server.UpdateResult{}, err
	}
	if err := writeUpdateSHAFile(shaPath, []byte(p.sha256+"  zteplus.xz\n"), 0o644); err != nil {
		restore()
		return server.UpdateResult{}, err
	}
	nextBin := filepath.Join(cfg.RuntimeDir, "bin", "zteplus.next")
	moved, err := moveOrCopyUpdateBinary(p.binPath, nextBin, maxSelfUpdateBinary, 0o755, func() error {
		return a.checkUpdateTmpfsSpace(cfg.RuntimeDir, p.binSize)
	})
	if err != nil {
		restore()
		return server.UpdateResult{}, err
	}
	_ = os.Remove(p.pkgPath)
	if !moved {
		_ = os.Remove(p.binPath)
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	a.updatePending = nil
	a.pluginHost.restarting.Store(true)
	return server.UpdateResult{OK: true, Pending: true, Restart: true, State: nextState}, nil
}

// applyUpdateInPlaceLocked performs a RAM-backed safe in-place swap when
// /Plugin cannot keep two copies of zteplus.xz above the flash floor. Caller
// must hold a.updateOpMu, a.pluginHost.mu, and a.updateMu.
func (a *App) applyUpdateInPlaceLocked(
	cfg config.Config,
	p *updatePending,
	now time.Time,
	pkgPath, shaPath string,
	oldPkgBytes, oldSHABytes []byte,
	oldSHAErr error,
	oldState updateStateDisk,
	floor int64,
) (server.UpdateResult, error) {
	oldSHA := util.SHA256Hex(oldPkgBytes)
	inPlaceNeed := p.size + updateInPlaceOverheadBytes
	restoreOldInPlace := func() error {
		var errs []error
		if err := util.AtomicWriteFile(pkgPath, oldPkgBytes, 0o644); err != nil {
			// If flashguard refused or a temp sibling cannot fit next to a
			// partial/corrupt pkgPath, remove pkgPath and write back directly.
			_ = os.Remove(pkgPath)
			if werr := writeSyncFile(pkgPath, oldPkgBytes, 0o644); werr != nil {
				errs = append(errs, fmt.Errorf("恢复原安装包失败: %w (atomic: %v)", werr, err))
			}
		}
		if oldSHAErr == nil {
			if err := util.AtomicWriteFile(shaPath, oldSHABytes, 0o644); err != nil {
				if werr := writeSyncFile(shaPath, oldSHABytes, 0o644); werr != nil {
					errs = append(errs, fmt.Errorf("恢复原校验文件失败: %w", werr))
				}
			}
		} else if errors.Is(oldSHAErr, os.ErrNotExist) {
			_ = os.Remove(shaPath)
		}
		fsyncDir(a.binDir)
		return errors.Join(errs...)
	}

	// Step 1: Drop superseded .prev* files and unlink old zteplus.xz while
	// keeping oldPkgBytes intact in RAM.
	_ = a.reclaimUpdateBackupLocked()
	if err := os.Remove(pkgPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return server.UpdateResult{}, err
	}
	fsyncDir(a.binDir)

	// Step 2: Confirm real flash space jumped high enough to write the new
	// package while staying above the safety floor.
	free2, err := a.flashFree(a.binDir)
	if err != nil {
		if rerr := restoreOldInPlace(); rerr != nil {
			return server.UpdateResult{}, errors.Join(fmt.Errorf("无法读取扩展存储区可用空间: %w", err), rerr)
		}
		return server.UpdateResult{}, fmt.Errorf("无法读取扩展存储区可用空间: %w", err)
	}
	if free2 < floor || free2-inPlaceNeed < floor {
		spaceErr := a.formatUpdateSpaceError(free2, inPlaceNeed, floor)
		if rerr := restoreOldInPlace(); rerr != nil {
			return server.UpdateResult{}, errors.Join(spaceErr, rerr)
		}
		return server.UpdateResult{}, spaceErr
	}

	// Step 3: Write new zteplus.xz and verify its SHA-256 on flash.
	if err := writeUpdatePackageFile(pkgPath, p.pkgPath, maxSelfUpdatePackage, 0o644); err != nil {
		if rerr := restoreOldInPlace(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	gotSHA, err := util.SHA256File(pkgPath)
	if err != nil || !strings.EqualFold(gotSHA, p.sha256) {
		verifyErr := errors.New("写入后升级包 SHA-256 校验失败")
		if err != nil {
			verifyErr = fmt.Errorf("写入后无法校验升级包 SHA-256: %w", err)
		}
		if rerr := restoreOldInPlace(); rerr != nil {
			return server.UpdateResult{}, errors.Join(verifyErr, rerr)
		}
		return server.UpdateResult{}, verifyErr
	}

	// Step 4: Write sidecar SHA-256.
	if err := writeUpdateSHAFile(shaPath, []byte(p.sha256+"  zteplus.xz\n"), 0o644); err != nil {
		if rerr := restoreOldInPlace(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}

	// Step 5: Stage zteplus.next in tmpfs and persist confirmed state (no flash
	// .prev exists for cross-reboot rollback after an in-place swap).
	nextBin := filepath.Join(cfg.RuntimeDir, "bin", "zteplus.next")
	moved, err := moveOrCopyUpdateBinary(p.binPath, nextBin, maxSelfUpdateBinary, 0o755, func() error {
		return a.checkUpdateTmpfsSpace(cfg.RuntimeDir, p.binSize)
	})
	if err != nil {
		if rerr := restoreOldInPlace(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	appliedAt := now.UTC().Format(time.RFC3339)
	nextState := server.UpdateState{
		Pending: false, PreviousSHA256: oldSHA, PreviousVersion: currentReleaseVersion(),
		TargetSHA256: p.sha256, TargetVersion: p.version,
		AppliedAt: appliedAt, ConfirmedAt: appliedAt, BootAttempts: 0,
		LastRollbackReason: oldState.LastRollbackReason,
	}
	if nextState.TargetVersion == "" {
		nextState.TargetVersion = "未知版本"
	}
	if err := a.writeUpdateStateDisk(updateStateDisk{UpdateState: nextState}); err != nil {
		_ = os.Remove(nextBin)
		if rerr := restoreOldInPlace(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	a.updatePendingFlag.Store(false)

	// Step 6: Clean up staging files and trigger restart.
	_ = os.Remove(p.pkgPath)
	if !moved {
		_ = os.Remove(p.binPath)
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	a.updatePending = nil
	a.pluginHost.restarting.Store(true)
	if a.log != nil {
		a.log.Printf("update: tight-flash RAM-backed in-place swap completed (%s)", nextState.TargetVersion)
	}
	return server.UpdateResult{OK: true, Pending: false, Restart: true, State: nextState}, nil
}

func (a *App) applyUpdateDirectELFLocked(ctx context.Context, cfg config.Config, p *updatePending, now time.Time) (server.UpdateResult, error) {
	target := a.directELFPath()
	shaPath := a.directELFSHAFile()
	md5Path := a.directELFMD5File()
	backupPath := a.directELFBackupPath()
	backupSHAPath := a.directELFBackupSHAFile()
	backupMD5Path := a.directELFBackupMD5File()
	targetNew := target + ".new"

	oldStat, okOld := regularFile(target)
	if !okOld {
		return server.UpdateResult{}, errors.New("当前直接执行二进制缺失")
	}
	oldState, stateExists, err := a.readUpdateStateDisk()
	if err != nil {
		return server.UpdateResult{}, err
	}
	need := directUpdatePeakFlashBytes(p.binSize, true)
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return server.UpdateResult{}, fmt.Errorf("无法读取扩展存储区可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	if free < floor || free-need < floor {
		return server.UpdateResult{}, a.formatUpdateSpaceError(free, need, floor)
	}

	oldSHA, err := util.SHA256File(target)
	if err != nil {
		return server.UpdateResult{}, err
	}
	oldMD5, err := md5FileHex(target)
	if err != nil {
		return server.UpdateResult{}, err
	}
	oldSHABytes, oldSHAErr := os.ReadFile(shaPath)
	oldMD5Bytes, oldMD5Err := os.ReadFile(md5Path)

	// Decompress verified .xz from tmpfs straight to <target>.new on /Plugin
	// so 256 MiB routers never pin a second ELF copy inside tmpfs.
	_ = os.Remove(targetNew)
	if err := a.decompressXZToFile(ctx, p.pkgPath, targetNew, p.binSize); err != nil {
		return server.UpdateResult{}, fmt.Errorf("升级包解压至闪存失败: %w", err)
	}
	if err := os.Chmod(targetNew, 0o755); err != nil {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, err
	}
	newBinSHA, err := util.SHA256File(targetNew)
	if err != nil || !strings.EqualFold(newBinSHA, p.binSHA256) {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, errors.New("解压后闪存二进制 SHA-256 校验失败")
	}
	newBinMD5, err := md5FileHex(targetNew)
	if err != nil {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, err
	}

	if err := backupPackageAtomicWithLimit(target, backupPath, maxSelfUpdateBinary, 0o755, nil, func() error {
		copyNeed := need + directELFFlashEstimate(oldStat.Size())
		if free < floor || free-copyNeed < floor {
			return a.formatUpdateSpaceError(free, copyNeed, floor)
		}
		return nil
	}); err != nil {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, err
	}
	if err := util.AtomicWriteFile(backupSHAPath, []byte(oldSHA+"  zteplus.prev\n"), 0o644); err != nil {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, err
	}
	if err := util.AtomicWriteFile(backupMD5Path, []byte(oldMD5+"  zteplus.prev\n"), 0o644); err != nil {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, err
	}

	nextState := server.UpdateState{
		Pending: true, PreviousSHA256: oldSHA, PreviousVersion: currentReleaseVersion(),
		TargetSHA256: newBinSHA, TargetVersion: p.version,
		AppliedAt: now.UTC().Format(time.RFC3339), BootAttempts: 0,
		LastRollbackReason: oldState.LastRollbackReason,
	}
	if nextState.TargetVersion == "" {
		nextState.TargetVersion = "未知版本"
	}
	if err := a.writeUpdateStateDisk(updateStateDisk{
		UpdateState:     nextState,
		TargetELFSHA256: p.binELFSHA256,
	}); err != nil {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, err
	}
	a.updatePendingFlag.Store(true)

	restore := func() {
		_ = os.Remove(targetNew)
		_ = backupPackageAtomicWithLimit(backupPath, target, maxSelfUpdateBinary, 0o755, nil, nil)
		_ = os.Chmod(target, 0o755)
		if oldSHAErr == nil {
			_ = util.AtomicWriteFile(shaPath, oldSHABytes, 0o644)
		} else {
			_ = os.Remove(shaPath)
		}
		if oldMD5Err == nil {
			_ = util.AtomicWriteFile(md5Path, oldMD5Bytes, 0o644)
		} else {
			_ = os.Remove(md5Path)
		}
		if stateExists {
			_ = a.writeUpdateStateDisk(oldState)
			a.updatePendingFlag.Store(oldState.Pending)
		} else {
			_ = os.Remove(a.updateStatePath())
			a.updatePendingFlag.Store(false)
		}
		fsyncDir(a.binDir)
	}

	if err := os.Rename(targetNew, target); err != nil {
		restore()
		return server.UpdateResult{}, err
	}
	fsyncDir(a.binDir)
	if err := writeUpdateSHAFile(shaPath, []byte(newBinSHA+"  zteplus\n"), 0o644); err != nil {
		restore()
		return server.UpdateResult{}, err
	}
	if err := util.AtomicWriteFile(md5Path, []byte(newBinMD5+"  zteplus\n"), 0o644); err != nil {
		restore()
		return server.UpdateResult{}, err
	}
	// Verify real post-write free space >= floor (2.5 MiB) before committing
	// and dropping staged rollback files (P1·09).
	if postFree, postErr := a.flashFree(a.binDir); postErr != nil || postFree < floor {
		restore()
		if postErr != nil {
			return server.UpdateResult{}, fmt.Errorf("写入后无法校验扩展存储区可用空间（已回退）: %w", postErr)
		}
		return server.UpdateResult{}, fmt.Errorf("写入后扩展存储区可用空间 %d 字节低于安全底线 %d 字节（已回退）", postFree, floor)
	}
	// Ensure no stale tmpfs .next intercepts main.go's syscall.Exec relaunch.
	_ = os.Remove(filepath.Join(cfg.RuntimeDir, "bin", "zteplus.next"))
	_ = os.Remove(p.pkgPath)
	if p.binPath != "" {
		_ = os.Remove(p.binPath)
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	a.updatePending = nil
	a.pluginHost.restarting.Store(true)
	return server.UpdateResult{OK: true, Pending: true, Restart: true, State: nextState}, nil
}

func regularFileExists(path string) bool {
	_, ok := regularFile(path)
	return ok
}

func (a *App) ConfirmUpdate(ctx context.Context) (outcomeValue server.UpdateResult, outcomeErr error) {
	finishEvent := a.beginOperation("ota.confirm", "update")
	defer func() { finishEvent(outcomeErr) }()
	unlockMaintenance, lockErr := a.beginPackageMaintenance()
	if lockErr != nil {
		return server.UpdateResult{}, lockErr
	}
	defer unlockMaintenance()
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	state, exists, err := a.readUpdateStateDisk()
	if err != nil {
		return server.UpdateResult{}, err
	}
	confirming := exists && state.Pending
	if confirming {
		// Enforce the same running binary version & ELF digest check as
		// autoConfirmUpdate so manual confirm never clears pending for a
		// mismatched executable (P1·09).
		if err := a.verifyRunningUpdateBinary(state); err != nil {
			return server.UpdateResult{}, fmt.Errorf("运行中的程序与待确认升级目标不一致，已拒绝确认: %w", err)
		}
		state.Pending = false
		state.ConfirmedAt = time.Now().UTC().Format(time.RFC3339)
		if err := a.writeUpdateStateDisk(state); err != nil {
			return server.UpdateResult{}, err
		}
	} else if !exists {
		state = updateStateDisk{}
	}
	a.updatePendingFlag.Store(false)
	if confirming {
		a.pluginTrialConfirmed()
	}
	var freed int64
	if !state.Pending {
		freed = a.reclaimUpdateBackupLocked()
	}
	a.removeLegacyPreUpdateConfig()
	return server.UpdateResult{OK: true, Pending: state.Pending, FreedBytes: freed, State: state.UpdateState}, nil
}

func (a *App) RollbackUpdate(ctx context.Context, reason string) (server.UpdateResult, error) {
	return a.rollbackUpdate(ctx, reason, nil)
}

func (a *App) rollbackUpdate(ctx context.Context, reason string, expected *updateStateDisk) (outcomeValue server.UpdateResult, outcomeErr error) {
	finishEvent := a.beginOperation("ota.rollback", "update")
	defer func() { finishEvent(outcomeErr) }()
	unlockMaintenance, lockErr := a.beginPackageMaintenance()
	if lockErr != nil {
		return server.UpdateResult{}, lockErr
	}
	defer unlockMaintenance()
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	a.pluginHost.mu.Lock()
	defer a.pluginHost.mu.Unlock()
	if expected != nil {
		current, exists, err := a.readUpdateStateDisk()
		if err != nil || !exists || current != *expected {
			return server.UpdateResult{}, errors.New("待升级目标已变化，已取消自动回退")
		}
	}
	cfg := a.store.Get()
	if a.isDirectELFMode() {
		return a.rollbackUpdateDirectELF(cfg, reason)
	}
	backupPath, backupSHAPath := a.updateBackupPath(), a.updateBackupSHAFile()
	bStat, okB := regularFile(backupPath)
	_, okS := regularFile(backupSHAPath)
	if !okB || !okS {
		return server.UpdateResult{}, errors.New("回退备份缺失，无法还原")
	}
	wantSHA := readSidecarSHA(backupSHAPath)
	if !isSHA256Hex(wantSHA) {
		return server.UpdateResult{}, errors.New("回退备份校验文件无效")
	}
	gotSHA, err := util.SHA256File(backupPath)
	if err != nil || !strings.EqualFold(gotSHA, wantSHA) {
		return server.UpdateResult{}, errors.New("回退备份 SHA-256 校验失败")
	}
	if bStat.Size() <= 0 || bStat.Size() > maxSelfUpdatePackage {
		return server.UpdateResult{}, errors.New("回退备份大小异常")
	}
	if err := a.checkUpdateTmpfsSpace(cfg.RuntimeDir, estDecompressedUpdateBytes(bStat.Size())); err != nil {
		return server.UpdateResult{}, err
	}
	tmpDir := filepath.Join(cfg.RuntimeDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return server.UpdateResult{}, err
	}
	bf, err := os.CreateTemp(tmpDir, "update-rollback-*.elf")
	if err != nil {
		return server.UpdateResult{}, err
	}
	binTmp := bf.Name()
	defer os.Remove(binTmp)
	lw := &boundedWriter{w: bf, remaining: maxSelfUpdateBinary}
	derr := a.updateDecompressor().Decompress(ctx, backupPath, lw)
	cerr := bf.Close()
	if lw.exceeded {
		return server.UpdateResult{}, errors.New("回退包解压超过 24 MiB 限制")
	}
	if derr != nil {
		return server.UpdateResult{}, fmt.Errorf("回退包解压失败: %w", derr)
	}
	if cerr != nil {
		return server.UpdateResult{}, cerr
	}
	binSHA, binSize, err := validateUpdateBinary(binTmp)
	if err != nil {
		return server.UpdateResult{}, err
	}

	// Stage and verify zteplus.next in tmpfs BEFORE replacing the flash package
	// so a tmpfs failure never leaves flash mutated without a runnable .next.
	nextBin := filepath.Join(cfg.RuntimeDir, "bin", "zteplus.next")
	if _, err := moveOrCopyUpdateBinary(binTmp, nextBin, maxSelfUpdateBinary, 0o755, func() error {
		return a.checkUpdateTmpfsSpace(cfg.RuntimeDir, binSize)
	}); err != nil {
		return server.UpdateResult{}, err
	}
	if gotNextSHA, serr := util.SHA256File(nextBin); serr != nil || !strings.EqualFold(gotNextSHA, binSHA) {
		_ = os.Remove(nextBin)
		return server.UpdateResult{}, errors.New("暂存回退二进制校验失败")
	}
	rollbackCommitted := false
	defer func() {
		if !rollbackCommitted {
			_ = os.Remove(nextBin)
		}
	}()

	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	state, _, err := a.readUpdateStateDisk()
	if err != nil {
		return server.UpdateResult{}, err
	}

	newSHASize := int64(len(wantSHA) + 2 + len("zteplus.xz\n"))
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return server.UpdateResult{}, fmt.Errorf("无法读取扩展存储区可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	metaNeed := newSHASize + updateStateReserveBytes
	if free < floor || free-floor < metaNeed+16384 {
		return server.UpdateResult{}, fmt.Errorf("闪存空间不足，无法回退：可用 %s，需要 %s", util.HumanBytes(free), util.HumanBytes(floor+metaNeed+16384))
	}
	pkgPath, shaPath := a.updatePackagePath(), a.updateSHAFile()
	oldSHABytes, oldSHAErr := os.ReadFile(shaPath)
	var oldPkgBak string
	var oldPkgBakCopiedBytes int64
	hadOldPkg := false
	if curPkgStat, ok := regularFile(pkgPath); ok {
		hadOldPkg = true
		bak := filepath.Join(a.binDir, fmt.Sprintf(".zteplus.xz.rb-bak-%d", time.Now().UnixNano()))
		if lerr := linkFileAtomic(pkgPath, bak); lerr == nil {
			oldPkgBak = bak
		} else {
			copyNeed := curPkgStat.Size() + bStat.Size() + metaNeed
			if free < floor || free-copyNeed < floor {
				return server.UpdateResult{}, fmt.Errorf("闪存空间不足，无法回退：可用 %.2f MiB，需要 %.2f MiB，需保留 %.2f MiB 底线",
					bytesToMiB(free), bytesToMiB(copyNeed), bytesToMiB(floor))
			}
			if cerr := copyFileAtomic(bak, pkgPath, maxSelfUpdatePackage, 0o644); cerr != nil {
				return server.UpdateResult{}, fmt.Errorf("回退前备份当前安装包失败: %w", cerr)
			}
			oldPkgBak = bak
			oldPkgBakCopiedBytes = curPkgStat.Size()
		}
	}
	defer func() {
		if oldPkgBak != "" {
			_ = os.Remove(oldPkgBak)
		}
	}()
	restoreFlash := func() error {
		var restoreErrs []error
		if oldPkgBak != "" {
			if err := os.Rename(oldPkgBak, pkgPath); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("恢复原安装包失败: %w", err))
			} else {
				fsyncDir(a.binDir)
				oldPkgBak = ""
			}
		} else if !hadOldPkg {
			if err := os.Remove(pkgPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				restoreErrs = append(restoreErrs, fmt.Errorf("清理残留安装包失败: %w", err))
			} else {
				fsyncDir(a.binDir)
			}
		}
		if oldSHAErr == nil {
			if err := util.AtomicWriteFile(shaPath, oldSHABytes, 0o644); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("恢复原校验文件失败: %w", err))
			}
		} else if errors.Is(oldSHAErr, os.ErrNotExist) {
			if err := os.Remove(shaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				restoreErrs = append(restoreErrs, fmt.Errorf("清理残留校验文件失败: %w", err))
			}
		}
		return errors.Join(restoreErrs...)
	}

	if err := backupPackageAtomicChecked(backupPath, pkgPath, nil, func() error {
		copyNeed := oldPkgBakCopiedBytes + bStat.Size() + metaNeed
		if free < floor || free-copyNeed < floor {
			return fmt.Errorf("闪存空间不足，无法回退：可用 %.2f MiB，需要 %.2f MiB，需保留 %.2f MiB 底线",
				bytesToMiB(free), bytesToMiB(copyNeed), bytesToMiB(floor))
		}
		return nil
	}); err != nil {
		return server.UpdateResult{}, err
	}
	if err := writeUpdateSHAFile(shaPath, []byte(wantSHA+"  zteplus.xz\n"), 0o644); err != nil {
		if rerr := restoreFlash(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	if strings.TrimSpace(reason) == "" {
		reason = "手动回退"
	}
	state.Pending = false
	state.ConfirmedAt = ""
	state.TargetELFSHA256 = ""
	state.LastRollbackReason = reason
	if err := a.writeUpdateStateDisk(state); err != nil {
		if rerr := restoreFlash(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	rollbackCommitted = true
	a.pluginHost.restarting.Store(true)
	a.updatePendingFlag.Store(false)
	a.removeLegacyPreUpdateConfig()
	return server.UpdateResult{OK: true, Pending: false, Restart: true, State: state.UpdateState}, nil
}

func (a *App) rollbackUpdateDirectELF(cfg config.Config, reason string) (server.UpdateResult, error) {
	target := a.directELFPath()
	shaPath := a.directELFSHAFile()
	md5Path := a.directELFMD5File()
	backupPath := a.directELFBackupPath()
	backupSHAPath := a.directELFBackupSHAFile()
	backupMD5Path := a.directELFBackupMD5File()
	targetNew := target + ".new"

	bStat, okB := regularFile(backupPath)
	_, okS := regularFile(backupSHAPath)
	if !okB || !okS {
		return server.UpdateResult{}, errors.New("回退备份缺失，无法还原")
	}
	wantSHA := readSidecarSHA(backupSHAPath)
	if !isSHA256Hex(wantSHA) {
		return server.UpdateResult{}, errors.New("回退备份校验文件无效")
	}
	if bStat.Size() <= 0 || bStat.Size() > maxSelfUpdateBinary {
		return server.UpdateResult{}, errors.New("回退备份大小异常")
	}
	gotSHA, _, err := validateUpdateBinary(backupPath)
	if err != nil || !strings.EqualFold(gotSHA, wantSHA) {
		return server.UpdateResult{}, errors.New("回退备份 SHA-256 或 ELF 校验失败")
	}
	wantMD5 := readSidecarSHA(backupMD5Path)
	if len(wantMD5) != 32 {
		wantMD5, err = md5FileHex(backupPath)
		if err != nil {
			return server.UpdateResult{}, err
		}
	} else if gotMD5, merr := md5FileHex(backupPath); merr != nil || !strings.EqualFold(gotMD5, wantMD5) {
		return server.UpdateResult{}, errors.New("回退备份 MD5 校验失败")
	}

	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	state, _, err := a.readUpdateStateDisk()
	if err != nil {
		return server.UpdateResult{}, err
	}
	free, err := a.flashFree(a.binDir)
	if err != nil {
		return server.UpdateResult{}, fmt.Errorf("无法读取扩展存储区可用空间: %w", err)
	}
	floor := cfg.Plugins.FlashFloorBytes
	metaNeed := int64(256) + updateStateReserveBytes
	if free < floor || free-floor < metaNeed+16384 {
		return server.UpdateResult{}, fmt.Errorf("闪存空间不足，无法回退：可用 %s，需要 %s", util.HumanBytes(free), util.HumanBytes(floor+metaNeed+16384))
	}

	oldSHABytes, oldSHAErr := os.ReadFile(shaPath)
	oldMD5Bytes, oldMD5Err := os.ReadFile(md5Path)
	var oldBak string
	if curStat, ok := regularFile(target); ok {
		bak := filepath.Join(a.binDir, fmt.Sprintf(".zteplus.rb-bak-%d", time.Now().UnixNano()))
		if lerr := linkFileAtomic(target, bak); lerr == nil {
			oldBak = bak
		} else {
			copyNeed := directELFFlashEstimate(curStat.Size()) + metaNeed
			if free < floor || free-copyNeed < floor {
				return server.UpdateResult{}, a.formatUpdateSpaceError(free, copyNeed, floor)
			}
			if cerr := copyFileAtomic(bak, target, maxSelfUpdateBinary, 0o755); cerr != nil {
				return server.UpdateResult{}, fmt.Errorf("回退前备份当前二进制失败: %w", cerr)
			}
			oldBak = bak
		}
	}
	defer func() {
		if oldBak != "" {
			_ = os.Remove(oldBak)
		}
	}()

	_ = os.Remove(targetNew)
	if err := linkFileAtomic(backupPath, targetNew); err != nil {
		copyNeed := directELFFlashEstimate(bStat.Size()) + metaNeed
		if free < floor || free-copyNeed < floor {
			return server.UpdateResult{}, a.formatUpdateSpaceError(free, copyNeed, floor)
		}
		if cerr := copyFileAtomic(targetNew, backupPath, maxSelfUpdateBinary, 0o755); cerr != nil {
			return server.UpdateResult{}, err
		}
	}
	_ = os.Chmod(targetNew, 0o755)
	if err := os.Rename(targetNew, target); err != nil {
		_ = os.Remove(targetNew)
		return server.UpdateResult{}, err
	}
	fsyncDir(a.binDir)

	restoreFlash := func() error {
		var restoreErrs []error
		if oldBak != "" {
			if err := os.Rename(oldBak, target); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("恢复原二进制失败: %w", err))
			} else {
				fsyncDir(a.binDir)
				oldBak = ""
			}
		}
		if oldSHAErr == nil {
			if err := util.AtomicWriteFile(shaPath, oldSHABytes, 0o644); err != nil {
				restoreErrs = append(restoreErrs, err)
			}
		}
		if oldMD5Err == nil {
			if err := util.AtomicWriteFile(md5Path, oldMD5Bytes, 0o644); err != nil {
				restoreErrs = append(restoreErrs, err)
			}
		}
		return errors.Join(restoreErrs...)
	}

	if err := writeUpdateSHAFile(shaPath, []byte(wantSHA+"  zteplus\n"), 0o644); err != nil {
		if rerr := restoreFlash(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	if err := util.AtomicWriteFile(md5Path, []byte(wantMD5+"  zteplus\n"), 0o644); err != nil {
		if rerr := restoreFlash(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	if strings.TrimSpace(reason) == "" {
		reason = "手动回退"
	}
	state.Pending = false
	state.ConfirmedAt = ""
	state.TargetELFSHA256 = ""
	state.LastRollbackReason = reason
	if err := a.writeUpdateStateDisk(state); err != nil {
		if rerr := restoreFlash(); rerr != nil {
			return server.UpdateResult{}, errors.Join(err, rerr)
		}
		return server.UpdateResult{}, err
	}
	_ = os.Remove(filepath.Join(cfg.RuntimeDir, "bin", "zteplus.next"))
	a.pluginHost.restarting.Store(true)
	a.updatePendingFlag.Store(false)
	a.removeLegacyPreUpdateConfig()
	return server.UpdateResult{OK: true, Pending: false, Restart: true, State: state.UpdateState}, nil
}

func (a *App) DeleteUpdateBackup(ctx context.Context) (server.UpdateResult, error) {
	unlockMaintenance, lockErr := a.beginPackageMaintenance()
	if lockErr != nil {
		return server.UpdateResult{}, lockErr
	}
	defer unlockMaintenance()
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	state, exists, err := a.readUpdateState()
	if err != nil {
		return server.UpdateResult{}, err
	}
	if !exists {
		state = server.UpdateState{}
	}
	if state.Pending {
		return server.UpdateResult{}, errors.New("当前有待确认的更新，请先确认稳定或立即回退")
	}
	directMode := a.isDirectELFMode()
	curPath, prevPath, prevSHAPath := a.updatePackagePath(), a.updateBackupPath(), a.updateBackupSHAFile()
	if directMode {
		curPath, prevPath, prevSHAPath = a.directELFPath(), a.directELFBackupPath(), a.directELFBackupSHAFile()
	}
	curInfo, hasCur := regularFile(curPath)
	var freed int64
	if prevInfo, ok := regularFile(prevPath); ok {
		if err := os.Remove(prevPath); err != nil {
			return server.UpdateResult{}, err
		}
		if !hasCur || !os.SameFile(curInfo, prevInfo) {
			freed += prevInfo.Size()
		}
	}
	if shaInfo, ok := regularFile(prevSHAPath); ok {
		if err := os.Remove(prevSHAPath); err != nil {
			return server.UpdateResult{}, err
		}
		freed += shaInfo.Size()
	}
	if directMode {
		if md5Info, ok := regularFile(a.directELFBackupMD5File()); ok {
			if err := os.Remove(a.directELFBackupMD5File()); err != nil {
				return server.UpdateResult{}, err
			}
			freed += md5Info.Size()
		}
	}
	a.removeLegacyPreUpdateConfig()
	return server.UpdateResult{OK: true, Pending: false, FreedBytes: freed, State: state}, nil
}

func (a *App) UpdateStatus() server.UpdateStatus {
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	cfg := a.store.Get()
	directMode := a.isDirectELFMode()
	pkgPath, prevPath, prevSHAPath := a.updatePackagePath(), a.updateBackupPath(), a.updateBackupSHAFile()
	if directMode {
		pkgPath, prevPath, prevSHAPath = a.directELFPath(), a.directELFBackupPath(), a.directELFBackupSHAFile()
	}
	out := server.UpdateStatus{
		Version: currentReleaseVersion(), Build: buildStamp,
		PackagePath: pkgPath, ManifestURL: cfg.Update.ManifestURL,
		DefaultManifestURL: config.DefaultUpdateManifestURL,
		OnlineEnabled:      cfg.Update.OnlineEnabledOrDefault(),
		AutoCheck:          cfg.Update.AutoCheckOrDefault(),
	}
	curInfo, hasCur := regularFile(out.PackagePath)
	if hasCur {
		out.PackageExists = true
		out.PackageSize = curInfo.Size()
		if sum, err := util.SHA256File(out.PackagePath); err == nil {
			out.PackageSHA256 = sum
		}
	}
	state, _, stateErr := a.readUpdateState()
	if stateErr == nil {
		a.updatePendingFlag.Store(state.Pending)
	}
	out.State = state
	out.Pending = state.Pending
	if prevInfo, ok := regularFile(prevPath); ok {
		info := &server.UpdateBackupInfo{
			Path: prevPath, Exists: true, Size: prevInfo.Size(),
			ModTime: prevInfo.ModTime().UTC().Format(time.RFC3339),
		}
		if sum, err := util.SHA256File(prevPath); err == nil {
			info.SHA256 = sum
			if strings.EqualFold(sum, state.PreviousSHA256) {
				info.Version = state.PreviousVersion
			}
		}
		out.Backup = info
		if !hasCur || !os.SameFile(curInfo, prevInfo) {
			out.ReclaimableBytes += prevInfo.Size()
		}
	}
	if st, ok := regularFile(prevSHAPath); ok {
		out.ReclaimableBytes += st.Size()
	}
	if directMode {
		if st, ok := regularFile(a.directELFBackupMD5File()); ok {
			out.ReclaimableBytes += st.Size()
		}
	}
	if a.updateLastCheck != nil {
		cp := *a.updateLastCheck
		out.LastCheck = &cp
	}
	out.LastCheckError = a.updateLastCheckErr
	switch {
	case !out.OnlineEnabled:
		out.CheckState = "disabled"
	case a.updateLastCheckErr != "":
		out.CheckState = "source_unreachable"
	case a.updateLastCheck == nil:
		out.CheckState = "unchecked"
	case a.updateLastCheck.HasUpdate:
		out.CheckState = "update_available"
	default:
		out.CheckState = "up_to_date"
	}
	return out
}

// UpdateSettings updates online update / periodic check switches and optional
// custom manifest URL.  Disabling online updates immediately clears any cached
// update notification so the UI stops prompting.
func (a *App) UpdateSettings(_ context.Context, patch server.UpdateSettingsPatch) (server.UpdateStatus, error) {
	if patch.ManifestURL != nil {
		u := strings.TrimSpace(*patch.ManifestURL)
		if u != "" {
			if err := a.validateRemoteURL(u); err != nil {
				return server.UpdateStatus{}, err
			}
		}
	}
	manifestChanged := false
	if err := a.store.Update(func(c *config.Config) error {
		if patch.OnlineEnabled != nil {
			v := *patch.OnlineEnabled
			c.Update.OnlineEnabled = &v
			if !v {
				f := false
				c.Update.AutoCheck = &f
			}
		}
		if patch.AutoCheck != nil {
			v := *patch.AutoCheck
			c.Update.AutoCheck = &v
			if v && !c.Update.OnlineEnabledOrDefault() {
				t := true
				c.Update.OnlineEnabled = &t
			}
		}
		if patch.ManifestURL != nil {
			u := strings.TrimSpace(*patch.ManifestURL)
			if u == config.DefaultUpdateManifestURL {
				u = ""
			}
			if c.Update.ManifestURL != u {
				manifestChanged = true
			}
			c.Update.ManifestURL = u
		}
		return nil
	}); err != nil {
		return server.UpdateStatus{}, err
	}
	if (patch.OnlineEnabled != nil && !*patch.OnlineEnabled) || manifestChanged {
		a.updateMu.Lock()
		a.updateCheckGen++
		if a.updateCheckCancel != nil {
			a.updateCheckCancel()
			a.updateCheckCancel = nil
		}
		a.updateLastCheck = nil
		a.updateLastCheckErr = ""
		a.updateMu.Unlock()
	}
	return a.UpdateStatus(), nil
}

func (a *App) maybeStartUpdateCheck(ctx context.Context) {
	delay := a.opts.UpdateCheckInitialDelay
	if delay <= 0 {
		delay = defaultUpdateCheckDelay
	}
	period := a.opts.UpdateCheckInterval
	if period <= 0 {
		period = defaultUpdateCheckPeriod
	}
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		runOnce := func() {
			if a.UpdatePending() {
				return
			}
			cfg := a.store.Get()
			if !cfg.Update.AutoCheckOrDefault() {
				return
			}
			checkCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			if _, err := a.CheckUpdate(checkCtx, ""); err != nil {
				a.log.Printf("update: background check skipped: %v", err)
			}
		}
		runOnce()
		tk := time.NewTicker(period)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				runOnce()
			}
		}
	}()
}

func (a *App) maybeStartUpdateConfirm(ctx context.Context) {
	delay := a.opts.UpdateConfirmDelay
	if delay <= 0 {
		delay = defaultUpdateAutoConfirm
	}
	a.updateMu.Lock()
	state, exists, err := a.readUpdateStateDisk()
	if err != nil || !exists || !state.Pending {
		if err == nil {
			a.updatePendingFlag.Store(false)
		}
		a.updateMu.Unlock()
		return
	}
	a.updatePendingFlag.Store(true)
	state.BootAttempts++
	if err := a.writeUpdateStateDisk(state); err != nil {
		a.log.Printf("update: record boot attempt: %v", err)
	}
	a.updateMu.Unlock()
	go a.autoConfirmUpdate(ctx, delay)
}

func (a *App) verifyRunningUpdateBinary(state updateStateDisk) error {
	normVer := func(s string) string {
		return strings.TrimPrefix(strings.TrimSpace(s), "v")
	}
	if wantVer := normVer(state.TargetVersion); wantVer != "" && wantVer != "未知版本" {
		curVer := normVer(currentReleaseVersion())
		modVer := normVer(model.Version)
		if curVer != wantVer && modVer != wantVer {
			return fmt.Errorf("运行版本 %q (model=%q) 与待确认目标版本 %q 不一致", curVer, modVer, wantVer)
		}
	}
	if wantELF := strings.ToLower(strings.TrimSpace(state.TargetELFSHA256)); wantELF != "" {
		exeFn := a.opts.UpdateSelfExecutable
		if exeFn == nil {
			exeFn = os.Executable
		}
		exePath, err := exeFn()
		if err != nil || strings.TrimSpace(exePath) == "" {
			return fmt.Errorf("无法定位当前运行程序路径: %w", err)
		}
		rawSHA, fullSHA, err := elfBinarySHA256(exePath)
		if err != nil {
			return fmt.Errorf("无法校验当前运行程序 SHA-256: %w", err)
		}
		if !strings.EqualFold(rawSHA, wantELF) && !strings.EqualFold(fullSHA, wantELF) {
			return fmt.Errorf("当前运行程序 SHA-256 (%s / raw=%s) 与待确认目标 ELF (%s) 不一致", fullSHA, rawSHA, wantELF)
		}
	}
	return nil
}

// SetUpdateStopHook requests orderly teardown when an unverified
// upgrade has no usable previous generation.
func (a *App) SetUpdateStopHook(stop func()) {
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	a.updateStopHook = stop
}

// CheckUpgradeServices checks only local prerequisites. Internet availability
// and third-party plugin health must not determine host rollback.
func (a *App) CheckUpgradeServices(ctx context.Context) error {
	cfg, err := a.store.ValidateFile()
	if err != nil {
		return errors.New("主程序配置无法验证")
	}
	if a.localDNSNeeded(cfg) && (a.dns == nil || !a.dns.Running()) {
		return errors.New("本机 DNS 未就绪")
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unix", filepath.Join(a.store.Get().RuntimeDir, "control", "ctl.sock"))
	if err != nil {
		return errors.New("本机控制接口未就绪")
	}
	return conn.Close()
}

func (a *App) recoverFailedUpdate(ctx context.Context, expected updateStateDisk, reason string, restart, stop func()) {
	if ctx.Err() != nil {
		return
	}
	if a.hasUpdateBackupPair() {
		res, err := a.rollbackUpdate(ctx, reason, &expected)
		if err == nil {
			if res.Restart && restart != nil {
				restart()
			}
			return
		}
		a.log.Printf("update: automatic rollback unavailable")
	}
	if stop == nil {
		return
	}
	release, lockErr := a.beginPackageMaintenance()
	if lockErr == nil {
		defer release()
	}
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	current, ok, err := a.readUpdateStateDisk()
	if err != nil || !ok || current != expected || ctx.Err() != nil {
		return
	}
	if lockErr != nil {
		// The other maintainer owns persistent state. Only stop if this
		// process is still serving the candidate that failed our probe.
		a.log.Printf("update: maintenance already in progress, stopping failed candidate")
		stop()
		return
	}
	// Keep the failed candidate pending for inspection and suppress future
	// starts, including after a cold boot. Shutdown restores the stock path.
	if err := util.AtomicWriteFile(a.store.Path()+".direct", []byte("upgrade failed\n"), 0600); err != nil {
		a.log.Printf("update: cannot persist direct mode, verify startup via SSH")
	}
	stop()
}

func (a *App) autoConfirmUpdate(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	a.updateMu.Lock()
	state, exists, err := a.readUpdateStateDisk()
	healthCheck := a.updateHealthCheck
	restartHook := a.updateRestartHook
	stopHook := a.updateStopHook
	if err != nil || !exists || !state.Pending {
		if err == nil {
			a.updatePendingFlag.Store(false)
		}
		a.updateMu.Unlock()
		return
	}
	a.updateMu.Unlock()

	if a.safeMode.Load() {
		a.recoverFailedUpdate(ctx, state, "升级后进入安全模式", restartHook, stopHook)
		return
	}
	if healthCheck == nil {
		healthCheck = a.opts.UpdateHealthCheck
	}
	if healthCheck != nil {
		const maxRetries = 3
		retryDelay := delay / 4
		if retryDelay > 3*time.Second {
			retryDelay = 3 * time.Second
		}
		if retryDelay <= 0 {
			retryDelay = 20 * time.Millisecond
		}
		var healthErr error
		for attempt := 0; attempt <= maxRetries; attempt++ {
			healthErr = healthCheck(ctx)
			if healthErr == nil {
				break
			}
			if attempt == maxRetries {
				break
			}
			a.log.Printf("update: auto confirm HTTP health check attempt %d/%d failed (%v); retrying in %v", attempt+1, maxRetries+1, healthErr, retryDelay)
			retryTimer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				retryTimer.Stop()
				return
			case <-retryTimer.C:
			}
		}
		if healthErr != nil {
			a.log.Printf("update: auto confirm refused after %d HTTP health check attempts: %v", maxRetries+1, healthErr)
			a.raiseAlert(model.Alert{
				ID:      "update-confirm-health-failed",
				Level:   "warn",
				Code:    "update_confirm_health_failed",
				Message: fmt.Sprintf("控制台健康检查连续 %d 次未通过，已拒绝自动确认更新: %s", maxRetries+1, healthErr.Error()),
			})
			a.recoverFailedUpdate(ctx, state, "升级后本机健康检查失败", restartHook, stopHook)
			return
		}
	}
	if err := a.verifyRunningUpdateBinary(state); err != nil {
		a.log.Printf("update: auto confirm refused (running binary mismatch): %v", err)
		a.raiseAlert(model.Alert{
			ID:      "update-confirm-mismatch",
			Level:   "error",
			Code:    "update_confirm_mismatch",
			Message: "运行中的程序与待确认升级目标不一致，已拒绝自动确认: " + err.Error(),
		})
		a.recoverFailedUpdate(ctx, state, "运行程序校验不匹配，已自动回退", restartHook, stopHook)
		return
	}

	verified := state
	a.updateOpMu.Lock()
	defer a.updateOpMu.Unlock()
	a.updateMu.Lock()
	defer a.updateMu.Unlock()
	state, exists, err = a.readUpdateStateDisk()
	if err != nil || !exists || !state.Pending {
		if err == nil {
			a.updatePendingFlag.Store(false)
		}
		return
	}
	if state != verified || ctx.Err() != nil || a.safeMode.Load() {
		return
	}
	state.Pending = false
	state.ConfirmedAt = time.Now().UTC().Format(time.RFC3339)
	finishEvent := a.beginOperation("ota.confirm", "automatic")
	err = a.writeUpdateStateDisk(state)
	finishEvent(err)
	if err != nil {
		a.log.Printf("update: auto confirm: %v", err)
		return
	}
	a.updatePendingFlag.Store(false)
	a.pluginTrialConfirmed()
	if freed := a.reclaimUpdateBackupLocked(); freed > 0 && a.log != nil {
		a.log.Printf("update: auto-confirmed; reclaimed %d bytes of previous backup", freed)
	}
	a.removeLegacyPreUpdateConfig()
}
