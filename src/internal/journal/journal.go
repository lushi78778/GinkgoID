package journal

// 实现独立于业务数据库的处置日志，支撑事务中断和旧快照恢复。
// 每行一条 JSON 记录。追加受文件锁保护，重放用动作标识配对准备记录和完成记录。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// Journal 封装独立处置日志文件的排他追加与读取操作，见技术文档 §14.3。
type Journal struct {
	path string
}

// Open 校验独立处置日志的绝对路径并返回 Journal 实例。
func Open(path string) (*Journal, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("处置日志路径必须为非空绝对路径")
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("检查处置日志目录: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("处置日志父路径不是目录")
	}
	return &Journal{path: path}, nil
}

// Append 在排他 flock 保护下追加单行 JSONL 处置记录，并同步刷盘文件与父目录。
func (j *Journal) Append(ctx context.Context, entry model.PrivacyJournalEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if entry.ActionID == "" || entry.Action == "" || entry.Status == "" {
		return errors.New("处置记录缺少必要字段")
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("序列化处置记录: %w", err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("打开处置日志: %w", err)
	}
	defer func() {
		_ = flockRetry(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}()
	if err := lockFile(ctx, f, syscall.LOCK_EX); err != nil {
		return fmt.Errorf("获取处置日志排他锁: %w", err)
	}
	// 若上次崩溃在文件末尾遗留了无换行符的半行残片，先截断修复再追加，防止新记录拼接损坏 JSONL。
	if err := truncateIncompleteTail(f); err != nil {
		return fmt.Errorf("清理处置日志尾部残片: %w", err)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("定位处置日志末尾: %w", err)
	}
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("写入处置记录: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("刷盘处置日志: %w", err)
	}
	if err := syncDir(filepath.Dir(j.path)); err != nil {
		return fmt.Errorf("刷盘处置日志目录: %w", err)
	}
	return nil
}

// truncateIncompleteTail 在持有排他锁时检查并截断文件末尾缺少换行符的不完整残片。
func truncateIncompleteTail(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	if size == 0 {
		return nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], size-1); err != nil {
		return err
	}
	if last[0] == '\n' {
		return nil
	}
	// 从尾部逐块找最后一个换行，持锁期间最多分配一个扫描块。
	var page [4096]byte
	cut := int64(0)
	for end := size - 1; end > 0; {
		start := max(0, end-int64(len(page)))
		block := page[:end-start]
		if _, err := f.ReadAt(block, start); err != nil {
			return err
		}
		if i := bytes.LastIndexByte(block, '\n'); i >= 0 {
			cut = start + int64(i) + 1
			break
		}
		end = start
	}
	if err := f.Truncate(cut); err != nil {
		return err
	}
	return f.Sync()
}

func flockRetry(fd, how int) error {
	for {
		err := syscall.Flock(fd, how)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func lockFile(ctx context.Context, f *os.File, how int) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := flockRetry(int(f.Fd()), how|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// ReadAll 在共享 flock 下按写入顺序读取全部处置记录，日志缺失时返回错误。
func (j *Journal) ReadAll(ctx context.Context) ([]model.PrivacyJournalEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(j.path)
	if err != nil {
		return nil, fmt.Errorf("读取处置日志: %w", err)
	}
	defer func() {
		_ = flockRetry(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}()
	if err := lockFile(ctx, f, syscall.LOCK_SH); err != nil {
		return nil, fmt.Errorf("获取处置日志共享锁: %w", err)
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("读取处置日志内容: %w", err)
	}
	hasTrailingNewline := len(data) == 0 || data[len(data)-1] == '\n'
	rawLines := strings.Split(string(data), "\n")
	var entries []model.PrivacyJournalEntry
	for idx, rawLine := range rawLines {
		lineNo := idx + 1
		text := strings.TrimSpace(rawLine)
		if text == "" {
			continue
		}
		var entry model.PrivacyJournalEntry
		if err := json.Unmarshal([]byte(text), &entry); err != nil {
			// 仅忽略文件末尾缺少换行符的不完整崩溃写入残片；完整行损坏仍直接报错。
			if idx == len(rawLines)-1 && !hasTrailingNewline {
				break
			}
			return nil, fmt.Errorf("解析处置日志第 %d 行: %w", lineNo, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// Pending 返回所有已写入 pending 但尚未有对应 completed 状态的待重放处置记录。
func (j *Journal) Pending(ctx context.Context) ([]model.PrivacyJournalEntry, error) {
	entries, err := j.ReadAll(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	completed := make(map[string]struct{})
	for _, e := range entries {
		if e.Status == "completed" {
			completed[e.ActionID] = struct{}{}
		}
	}
	var pending []model.PrivacyJournalEntry
	seenPending := make(map[string]struct{})
	for _, e := range entries {
		if e.Status != "pending" {
			continue
		}
		if _, done := completed[e.ActionID]; done {
			continue
		}
		if _, dup := seenPending[e.ActionID]; dup {
			continue
		}
		seenPending[e.ActionID] = struct{}{}
		pending = append(pending, e)
	}
	return pending, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() {
		_ = d.Close()
	}()
	return d.Sync()
}
