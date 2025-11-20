package main

import (
	"log"

	"github.com/BurntSushi/toml"
)

// Config 应用配置
type Config struct {
	DataDir string `toml:"data_dir"`
	DbKey   string `toml:"db_key"`
}

// LoadConfig 从文件加载配置
func LoadConfig(path string) (*Config, error) {
	var config Config
	if _, err := toml.DecodeFile(path, &config); err != nil {
		return nil, err
	}

	log.Println("config.data_dir:", config.DataDir)
	log.Println("config.db_key:", config.DbKey)

	return &config, nil
}
