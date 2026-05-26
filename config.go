package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Config struct {
	Feishu FeishuConfig `json:"feishu"`
	TOS    TOSConfig    `json:"tos"`
}

type FeishuConfig struct {
	Webhook string `json:"webhook"`
	Secret  string `json:"secret"`
}

type TOSConfig struct {
	AccessKey  string `json:"access_key"`
	SecretKey  string `json:"secret_key"`
	Endpoint   string `json:"endpoint"`
	Region     string `json:"region"`
	BucketName string `json:"bucket_name"`
}

var cfg Config

func loadConfig() error {
	path := configPath()
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	return nil
}

func configPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "config.json"
	}
	return filepath.Join(filepath.Dir(exe), "config.json")
}
