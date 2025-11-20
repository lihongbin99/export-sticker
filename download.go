package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	outputDir   = "sticker"
	skipListDir = "db"
	skipFile    = "skip.txt"
	chromeUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
)

// SkipList 管理跳过列表
type SkipList struct {
	mu    sync.Mutex
	items map[string]string // md5 -> cdn_url
	file  string
}

// NewSkipList 创建跳过列表
func NewSkipList() *SkipList {
	return &SkipList{
		items: make(map[string]string),
		file:  filepath.Join(skipListDir, skipFile),
	}
}

// Load 从文件加载跳过列表
func (s *SkipList) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 创建目录（如果不存在）
	if err := os.MkdirAll(skipListDir, 0o755); err != nil {
		return err
	}

	file, err := os.Open(s.file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 文件不存在是正常的
		}
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) == 2 {
			s.items[parts[0]] = parts[1]
		}
	}

	return scanner.Err()
}

// ShouldSkip 检查是否应该跳过
func (s *SkipList) ShouldSkip(md5 string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, exists := s.items[md5]
	return exists
}

// Add 添加到跳过列表并保存到文件
func (s *SkipList) Add(md5, cdnURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 检查是否已存在
	if _, exists := s.items[md5]; exists {
		return nil // 已存在，不需要重复添加
	}

	// 添加到内存
	s.items[md5] = cdnURL

	// 追加到文件
	if err := os.MkdirAll(skipListDir, 0o755); err != nil {
		return err
	}

	file, err := os.OpenFile(s.file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()

	_, err = fmt.Fprintf(file, "%s %s\n", md5, cdnURL)
	return err
}

// CheckStickerExists 检查表情包是否已存在
func CheckStickerExists(md5 string) (string, bool, error) {
	pattern := filepath.Join(outputDir, fmt.Sprintf("%s.*", md5))
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return "", false, err
	}

	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", false, err
		}
		if info.Mode().IsRegular() {
			return match, true, nil
		}
	}

	exact := filepath.Join(outputDir, md5)
	if info, err := os.Stat(exact); err == nil && info.Mode().IsRegular() {
		return exact, true, nil
	} else if err != nil && !os.IsNotExist(err) {
		return "", false, err
	}

	return "", false, nil
}

// DownloadSticker 下载表情包
func DownloadSticker(client *http.Client, md5 string, cdnURL string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, cdnURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", chromeUA)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status code %d", resp.StatusCode)
	}

	// 读取前32字节检测文件类型
	sniffBuf := make([]byte, 32)
	n, err := io.ReadFull(resp.Body, sniffBuf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", err
	}
	sniffBuf = sniffBuf[:n]

	fileType := detectFileType(sniffBuf)
	if fileType == "" {
		fileType = "bin"
	}

	// 创建临时文件
	tmpFile, err := os.CreateTemp(outputDir, md5+"_")
	if err != nil {
		return "", err
	}

	removeTemp := true
	defer func() {
		tmpFile.Close()
		if removeTemp {
			os.Remove(tmpFile.Name())
		}
	}()

	// 写入文件
	if len(sniffBuf) > 0 {
		if _, err := tmpFile.Write(sniffBuf); err != nil {
			return "", err
		}
	}
	if _, err := io.Copy(tmpFile, resp.Body); err != nil {
		return "", err
	}
	if err := tmpFile.Sync(); err != nil {
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", err
	}

	// 重命名为最终文件名
	finalPath := filepath.Join(outputDir, fmt.Sprintf("%s.%s", md5, fileType))
	if err := os.Rename(tmpFile.Name(), finalPath); err != nil {
		return "", err
	}

	removeTemp = false
	return finalPath, nil
}

// detectFileType 通过文件头检测文件类型
func detectFileType(data []byte) string {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "png"
	case len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a"))):
		return "gif"
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "jpg"
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "webp"
	case len(data) >= 2 && bytes.Equal(data[:2], []byte("BM")):
		return "bmp"
	case len(data) >= 8 && (bytes.Equal(data[:4], []byte{0x00, 0x00, 0x00, 0x18}) ||
		bytes.Equal(data[:4], []byte{0x00, 0x00, 0x00, 0x20})) && bytes.Equal(data[4:8], []byte("ftyp")):
		return "mp4"
	default:
		if len(data) == 0 {
			return ""
		}
		mime := http.DetectContentType(data)
		switch mime {
		case "image/png":
			return "png"
		case "image/jpeg":
			return "jpg"
		case "image/gif":
			return "gif"
		case "image/webp":
			return "webp"
		default:
			return ""
		}
	}
}

// ProcessStickers 处理表情包下载任务
func ProcessStickers(client *http.Client, rows interface {
	Next() bool
	Scan(...interface{}) error
	Err() error
}, skipList *SkipList) (success, skipped, total int) {
	for rows.Next() {
		var md5, cdnURL string
		if err := rows.Scan(&md5, &cdnURL); err != nil {
			log.Fatalf("Failed to scan: %v", err)
		}
		total++

		if md5 == "" || cdnURL == "" {
			log.Printf("Skipping row %d due to empty md5 or cdn_url", total)
			skipped++
			continue
		}

		// 检查是否在跳过列表中
		if skipList.ShouldSkip(md5) {
			log.Printf("在跳过列表中 %s，跳过下载", md5)
			skipped++
			continue
		}

		if existingPath, exists, err := CheckStickerExists(md5); err != nil {
			log.Printf("检查文件失败 %s: %v", md5, err)
			continue
		} else if exists {
			log.Printf("已存在 %s，跳过下载", existingPath)
			skipped++
			continue
		}

		savedPath, err := DownloadSticker(client, md5, cdnURL)
		if err != nil {
			log.Printf("下载失败 %s -> %s: %v", md5, cdnURL, err)
			// 下载失败，添加到跳过列表
			if addErr := skipList.Add(md5, cdnURL); addErr != nil {
				log.Printf("添加到跳过列表失败 %s: %v", md5, addErr)
			} else {
				log.Printf("已添加到跳过列表 %s", md5)
			}
			continue
		}
		success++
		log.Printf("下载成功 [%d/%d]: %s -> %s", success, total, cdnURL, savedPath)
	}

	if err := rows.Err(); err != nil {
		log.Fatalf("rows error: %v", err)
	}

	return success, skipped, total
}
