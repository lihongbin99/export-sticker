package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	KeySize      = 32
	SaltSize     = 16
	IVSize       = 16
	SQLiteHeader = "SQLite format 3\x00"
)

var (
	iterCount = 256000
	hmacSize  = 64
	hashFunc  = func() hash.Hash { return sha512.New() }
	reserve   = IVSize + hmacSize
	pageSize  = 4096
)

// DBFile 数据库文件信息
type DBFile struct {
	Path       string
	Salt       []byte
	TotalPages int64
	FirstPage  []byte
}

// OpenDBFile 打开数据库文件并读取基本信息
func OpenDBFile(dbPath string, pageSize int) (*DBFile, error) {
	fp, err := os.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open file failed: %v", err)
	}
	defer fp.Close()

	fileInfo, err := fp.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat file failed: %v", err)
	}

	fileSize := fileInfo.Size()
	totalPages := fileSize / int64(pageSize)
	if fileSize%int64(pageSize) > 0 {
		totalPages++
	}

	buffer := make([]byte, pageSize)
	n, err := io.ReadFull(fp, buffer)
	if err != nil {
		return nil, fmt.Errorf("read file failed: %v", err)
	}
	if n != pageSize {
		return nil, fmt.Errorf("incomplete read: read %d bytes, expected %d", n, pageSize)
	}

	if bytes.Equal(buffer[:len(SQLiteHeader)-1], []byte(SQLiteHeader[:len(SQLiteHeader)-1])) {
		return nil, fmt.Errorf("already decrypted")
	}

	return &DBFile{
		Path:       dbPath,
		Salt:       buffer[:SaltSize],
		FirstPage:  buffer,
		TotalPages: totalPages,
	}, nil
}

// DecryptDBFile 解密数据库文件
func DecryptDBFile(dbPath string, dbKey string) (string, error) {
	output, decryptedPath, err := createTmpFile(dbPath)
	if err != nil {
		return "", fmt.Errorf("failed to create tmp file: %v", err)
	}
	defer output.Close()

	// 解码密钥
	key, err := hex.DecodeString(dbKey)
	if err != nil {
		return "", fmt.Errorf("failed to decode db key: %v", err)
	}

	// 打开数据库文件并读取基本信息
	dbInfo, err := OpenDBFile(dbPath, pageSize)
	if err != nil {
		return "", fmt.Errorf("failed to open db file: %v", err)
	}

	// 验证密钥
	if len(dbInfo.FirstPage) < pageSize || len(key) != KeySize {
		return "", fmt.Errorf("invalid key or page size")
	}

	encKey, macKey := deriveKeys(key, dbInfo.Salt)

	if !validateKey(dbInfo.FirstPage, macKey) {
		return "", fmt.Errorf("key validation failed")
	}

	// 写入SQLite头
	if _, err = output.Write([]byte(SQLiteHeader)); err != nil {
		return "", fmt.Errorf("failed to write sqlite header: %v", err)
	}

	// 打开数据库文件进行解密
	dbFile, err := os.Open(dbPath)
	if err != nil {
		return "", fmt.Errorf("failed to open db file: %v", err)
	}
	defer dbFile.Close()

	// 解密每一页
	pageBuf := make([]byte, pageSize)
	for curPage := int64(0); curPage < dbInfo.TotalPages; curPage++ {
		n, err := io.ReadFull(dbFile, pageBuf)
		if err != nil {
			if (err == io.EOF || err == io.ErrUnexpectedEOF) && n > 0 {
				break
			}
			return "", fmt.Errorf("failed to read db file: %v", err)
		}

		// 检查页面是否全为零
		if isZeroPage(pageBuf) {
			if _, err = output.Write(pageBuf); err != nil {
				return "", fmt.Errorf("failed to write output: %v", err)
			}
			continue
		}

		// 解密页面
		decryptedData, err := decryptPage(pageBuf, encKey, macKey, curPage)
		if err != nil {
			return "", fmt.Errorf("failed to decrypt page: %v", err)
		}

		if _, err = output.Write(decryptedData); err != nil {
			return "", fmt.Errorf("failed to write output: %v", err)
		}
	}

	return decryptedPath, nil
}

// deriveKeys 从主密钥派生加密密钥和MAC密钥
func deriveKeys(key []byte, salt []byte) ([]byte, []byte) {
	encKey := pbkdf2.Key(key, salt, iterCount, KeySize, hashFunc)
	macSalt := xorBytes(salt, 0x3a)
	macKey := pbkdf2.Key(encKey, macSalt, 2, KeySize, hashFunc)
	return encKey, macKey
}

// validateKey 验证密钥是否正确
func validateKey(page1 []byte, macKey []byte) bool {
	mac := hmac.New(hashFunc, macKey)
	dataEnd := pageSize - reserve + IVSize
	mac.Write(page1[SaltSize:dataEnd])

	pageNoBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(pageNoBytes, 1)
	mac.Write(pageNoBytes)

	calculatedMAC := mac.Sum(nil)
	storedMAC := page1[dataEnd : dataEnd+hmacSize]

	return hmac.Equal(calculatedMAC, storedMAC)
}

// decryptPage 解密单个页面
func decryptPage(pageBuf []byte, encKey []byte, macKey []byte, pageNum int64) ([]byte, error) {
	offset := 0
	if pageNum == 0 {
		offset = SaltSize
	}

	// 验证HMAC
	mac := hmac.New(hashFunc, macKey)
	mac.Write(pageBuf[offset : pageSize-reserve+IVSize])

	pageNoBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(pageNoBytes, uint32(pageNum+1))
	mac.Write(pageNoBytes)

	hashMac := mac.Sum(nil)
	hashMacStartOffset := pageSize - reserve + IVSize
	hashMacEndOffset := hashMacStartOffset + hmacSize

	if !bytes.Equal(hashMac, pageBuf[hashMacStartOffset:hashMacEndOffset]) {
		return nil, fmt.Errorf("hash verification failed")
	}

	// 解密数据
	iv := pageBuf[pageSize-reserve : pageSize-reserve+IVSize]
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fmt.Errorf("create cipher failed: %v", err)
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	encrypted := make([]byte, pageSize-reserve-offset)
	copy(encrypted, pageBuf[offset:pageSize-reserve])
	mode.CryptBlocks(encrypted, encrypted)

	decryptedPage := append(encrypted, pageBuf[pageSize-reserve:pageSize]...)
	return decryptedPage, nil
}

// createTmpFile 创建临时文件用于存储解密后的数据库
func createTmpFile(dbFile string) (*os.File, string, error) {
	currentDir, err := os.Getwd()
	if err != nil {
		return nil, "", fmt.Errorf("failed to get current directory: %v", err)
	}

	dbOutputDir := filepath.Join(currentDir, "db")
	if err := os.MkdirAll(dbOutputDir, 0755); err != nil {
		return nil, "", fmt.Errorf("failed to create db directory: %v", err)
	}

	dbFileName := filepath.Base(dbFile)
	tmpFileName := strings.Replace(dbFileName, ".db", "_tmp.db", 1)
	tmpFilePath := filepath.Join(dbOutputDir, tmpFileName)

	// 删除已存在的文件
	if _, err := os.Stat(tmpFilePath); err == nil {
		if err := os.Remove(tmpFilePath); err != nil {
			return nil, "", fmt.Errorf("failed to remove existing file: %v", err)
		}
	}

	output, err := os.Create(tmpFilePath)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create tmp file: %v", err)
	}

	return output, tmpFilePath, nil
}

// xorBytes 对字节数组进行异或操作
func xorBytes(a []byte, b byte) []byte {
	result := make([]byte, len(a))
	for i := range a {
		result[i] = a[i] ^ b
	}
	return result
}

// isZeroPage 检查页面是否全为零
func isZeroPage(page []byte) bool {
	for _, b := range page {
		if b != 0 {
			return false
		}
	}
	return true
}
