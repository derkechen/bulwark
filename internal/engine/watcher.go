// 日志监听器：基于 inotify 事件驱动，实时监控日志文件变更
// 核心职责：
//  1. 监听日志目录，自动发现新文件
//  2. 检测文件写入事件，增量读取新内容
//  3. 处理日志轮转（rename / copytruncate / 新文件创建）
//  4. 维护文件游标，重启后从断点续读
package engine

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/derkechen/bulwark/internal/store"
	"github.com/fsnotify/fsnotify"
)

// Watcher 日志文件监听器
type Watcher struct {
	dirs       []string          // 监听的日志目录列表
	fsWatcher  *fsnotify.Watcher // inotify 封装
	store      *store.Store      // 持久化（游标）
	logger     *slog.Logger
	outputCh   chan<- RawLogLine // 输出通道：新日志行发送给解析引擎
	mu         sync.RWMutex
	files      map[string]*fileState // 当前跟踪的文件状态
	maxSizeMB  int                   // 单文件最大处理大小
	includeRot bool                  // 是否包含轮转文件
	cursorTick *time.Ticker          // 定时持久化游标
}

// RawLogLine 原始日志行（传递给解析引擎）
type RawLogLine struct {
	Line   string // 日志原文
	File   string // 来源文件路径
	Offset int64  // 该行在文件中的字节偏移
}

// fileState 单个文件的跟踪状态
type fileState struct {
	path   string
	inode  uint64 // 文件 inode，用于检测轮转
	offset int64  // 当前已读取的字节偏移
	size   int64  // 上次已知文件大小
	file   *os.File
	reader *bufio.Reader
	dirty  bool // 是否有未持久化的游标变更
}

// NewWatcher 创建日志监听器
func NewWatcher(dirs []string, st *store.Store, logger *slog.Logger, outputCh chan<- RawLogLine, maxSizeMB int, includeRot bool) (*Watcher, error) {
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	return &Watcher{
		dirs:       dirs,
		fsWatcher:  fsw,
		store:      st,
		logger:     logger,
		outputCh:   outputCh,
		files:      make(map[string]*fileState),
		maxSizeMB:  maxSizeMB,
		includeRot: includeRot,
		cursorTick: time.NewTicker(5 * time.Second), // 每 5 秒持久化游标
	}, nil
}

// Run 启动监听（阻塞，直到 ctx 取消）
func (w *Watcher) Run(ctx context.Context) error {
	w.logger.Info("日志监听器启动", "目录数", len(w.dirs))

	// 初始扫描：递归发现已存在的日志文件（含子目录），恢复游标并添加监听
	w.initialScan()

	// 事件循环
	for {
		select {
		case <-ctx.Done():
			w.logger.Info("日志监听器关闭中...")
			w.cursorTick.Stop()
			w.persistAllCursors()
			w.closeAllFiles()
			return w.fsWatcher.Close()

		case event, ok := <-w.fsWatcher.Events:
			if !ok {
				return nil
			}
			w.handleEvent(event)

		case err, ok := <-w.fsWatcher.Errors:
			if !ok {
				return nil
			}
			w.logger.Error("inotify 错误", "错误", err)

		case <-w.cursorTick.C:
			// 定时持久化所有脏游标
			w.persistAllCursors()
		}
	}
}

// handleEvent 处理文件系统事件
func (w *Watcher) handleEvent(event fsnotify.Event) {
	path := event.Name

	switch {
	case event.Has(fsnotify.Create):
		// 新建子目录：递归添加监听（fsnotify 不递归监听子目录）
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			w.logger.Debug("发现新子目录", "路径", path)
			w.addWatchDir(path, 1)
			return
		}
		if !w.isLogFile(path) {
			return
		}
		w.logger.Debug("发现新日志文件", "路径", path)
		w.trackFile(path)

	case event.Has(fsnotify.Write):
		if !w.isLogFile(path) {
			return
		}
		w.readNewLines(path)

	case event.Has(fsnotify.Rename):
		if !w.isLogFile(path) {
			return
		}
		w.logger.Debug("日志文件轮转（rename）", "路径", path)
		w.handleRotation(path)

	case event.Has(fsnotify.Remove):
		w.untrackFile(path)
	}
}

// maxWatchDepth 子目录递归监听的最大深度，防止深层目录树耗尽 inotify 配额
const maxWatchDepth = 4

// initialScan 初始扫描：递归发现已存在的日志文件并恢复游标
func (w *Watcher) initialScan() {
	for _, dir := range w.dirs {
		w.addWatchDir(dir, 0)
	}
	w.logger.Info("初始扫描完成", "跟踪文件数", len(w.files))
}

// addWatchDir 递归添加目录监听并跟踪其中的日志文件
// 注意：符号链接目录不递归（ReadDir 中非 IsDir），避免循环引用
func (w *Watcher) addWatchDir(dir string, depth int) {
	if err := w.fsWatcher.Add(dir); err != nil {
		w.logger.Warn("添加监听目录失败", "目录", dir, "错误", err)
		return
	}
	if depth == 0 {
		w.logger.Info("已监听目录", "路径", dir)
	} else {
		w.logger.Debug("已监听子目录", "路径", dir)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		w.logger.Warn("扫描目录失败", "目录", dir, "错误", err)
		return
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			if depth < maxWatchDepth {
				w.addWatchDir(path, depth+1)
			}
			continue
		}
		if w.isLogFile(path) {
			w.trackFile(path)
		}
	}
}

// trackFile 开始跟踪一个日志文件（恢复游标或从头开始）
func (w *Watcher) trackFile(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if _, exists := w.files[path]; exists {
		return
	}

	info, err := os.Stat(path)
	if err != nil {
		return
	}
	inode := getInode(path, info)

	// 尝试从数据库恢复游标
	var offset int64
	if cursor, err := w.store.GetCursor(path); err == nil {
		if cursor.Inode == inode {
			offset = cursor.Offset // inode 匹配：续读
		}
		// inode 不匹配：文件已替换，从头读取
	}

	f, err := os.Open(path)
	if err != nil {
		w.logger.Warn("打开日志文件失败", "路径", path, "错误", err)
		return
	}

	if offset > 0 {
		f.Seek(offset, io.SeekStart)
	}

	fs := &fileState{
		path:   path,
		inode:  inode,
		offset: offset,
		size:   info.Size(),
		file:   f,
		reader: bufio.NewReaderSize(f, 64*1024), // 64 KiB 读缓冲
	}
	w.files[path] = fs

	// 如果有未读内容，立即读取
	if info.Size() > offset {
		w.readFromState(fs)
	}
}

// readNewLines 增量读取文件新内容
func (w *Watcher) readNewLines(path string) {
	w.mu.RLock()
	fs, exists := w.files[path]
	w.mu.RUnlock()

	if !exists {
		w.trackFile(path)
		w.mu.RLock()
		fs, exists = w.files[path]
		w.mu.RUnlock()
		if !exists {
			return
		}
	}

	w.mu.Lock()
	w.readFromState(fs)
	w.mu.Unlock()
}

// readFromState 从文件状态中逐行读取新内容（调用方需持有写锁）
func (w *Watcher) readFromState(fs *fileState) {
	// 检查文件大小限制
	if w.maxSizeMB > 0 {
		if info, err := fs.file.Stat(); err == nil {
			if info.Size() > int64(w.maxSizeMB)*1024*1024 {
				w.logger.Warn("日志文件超出大小限制，跳过", "路径", fs.path)
				return
			}
		}
	}

	// 检测 copytruncate 轮转：文件变小了
	if info, err := fs.file.Stat(); err == nil && info.Size() < fs.offset {
		w.logger.Debug("检测到 copytruncate 轮转，重置游标", "路径", fs.path)
		fs.offset = 0
		fs.file.Seek(0, io.SeekStart)
		fs.reader.Reset(fs.file)
	}

	// 逐行读取
	for {
		line, err := fs.reader.ReadString('\n')
		if err != nil {
			break // EOF 或读取错误，等待下次事件
		}

		fs.offset += int64(len(line))
		fs.size = fs.offset
		fs.dirty = true

		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}

		// 发送到解析引擎（非阻塞）
		select {
		case w.outputCh <- RawLogLine{Line: trimmed, File: fs.path, Offset: fs.offset}:
		default:
			w.logger.Warn("解析通道已满，丢弃日志行", "来源", fs.path)
		}
	}
}

// handleRotation 处理日志轮转（rename 模式）
func (w *Watcher) handleRotation(path string) {
	w.mu.Lock()
	if fs, exists := w.files[path]; exists {
		w.readFromState(fs) // 读完剩余内容
		fs.file.Close()
		delete(w.files, path)
	}
	w.mu.Unlock()

	// 轮转后通常会立即创建新文件
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(path); err == nil {
		w.trackFile(path)
	}
}

// untrackFile 停止跟踪文件
func (w *Watcher) untrackFile(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if fs, exists := w.files[path]; exists {
		w.persistCursor(fs)
		fs.file.Close()
		delete(w.files, path)
		w.logger.Debug("停止跟踪文件", "路径", path)
	}
}

// persistAllCursors 持久化所有脏游标
func (w *Watcher) persistAllCursors() {
	w.mu.Lock()
	defer w.mu.Unlock()

	for _, fs := range w.files {
		if fs.dirty {
			w.persistCursor(fs)
			fs.dirty = false
		}
	}
}

// persistCursor 持久化单个文件游标
func (w *Watcher) persistCursor(fs *fileState) {
	if w.store == nil {
		return
	}
	w.store.PutCursor(&store.FileCursor{
		Path:    fs.path,
		Inode:   fs.inode,
		Offset:  fs.offset,
		Size:    fs.size,
		ModTime: time.Now().Unix(),
	})
}

// closeAllFiles 关闭所有跟踪的文件句柄
func (w *Watcher) closeAllFiles() {
	w.mu.Lock()
	defer w.mu.Unlock()

	for _, fs := range w.files {
		fs.file.Close()
	}
	w.files = make(map[string]*fileState)
}

// isLogFile 判断文件是否为需要处理的日志文件
func (w *Watcher) isLogFile(path string) bool {
	name := filepath.Base(path)

	// 包含轮转文件（如 access.log.1、access.log.gz）
	if w.includeRot {
		if strings.Contains(name, ".log") || strings.HasSuffix(name, ".gz") {
			return true
		}
	}

	// 主日志文件匹配
	logPatterns := []string{
		"access.log", "error.log", // Nginx / Apache
		"access_log", "error_log", // Nginx 备选命名
		".log", // 通用日志后缀
	}
	for _, p := range logPatterns {
		if strings.Contains(name, p) {
			return true
		}
	}

	return false
}
