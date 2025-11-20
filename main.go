package main

import (
	"bufio"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func main() {
	// 加载配置
	config, err := LoadConfig("config.toml")
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// 创建输出目录
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		log.Fatalf("Failed to create output directory %s: %v", outputDir, err)
	}

	// 加载跳过列表
	skipList := NewSkipList()
	if err := skipList.Load(); err != nil {
		log.Fatalf("Failed to load skip list: %v", err)
	}
	log.Println("跳过列表加载成功")

	// 解密数据库
	dbPath := filepath.Join(config.DataDir, "db_storage\\emoticon\\emoticon.db")
	log.Println("dbPath:", dbPath)

	decryptedPath, err := DecryptDBFile(dbPath, config.DbKey)
	if err != nil {
		log.Fatalf("Failed to decrypt db file: %v", err)
	}
	log.Println("decrypt db file success, path:", decryptedPath)

	// 打开解密后的数据库
	db, err := sql.Open("sqlite3", decryptedPath)
	if err != nil {
		log.Fatalf("Failed to open decrypted db: %v", err)
	}
	defer db.Close()

	// 查询表情包数据
	querySQL := `SELECT md5, cdn_url FROM "kNonStoreEmoticonTable"`
	rows, err := db.Query(querySQL)
	if err != nil {
		log.Fatalf("Failed to query: %v", err)
	}
	defer rows.Close()

	// 处理下载任务
	client := &http.Client{Timeout: 60 * time.Second}
	success, skipped, total := ProcessStickers(client, rows, skipList)

	log.Printf("处理完成：成功 %d，跳过 %d，总计 %d", success, skipped, total)

	// 按任意键退出
	fmt.Println("\n按回车键退出...")
	bufio.NewReader(os.Stdin).ReadBytes('\n')
}
