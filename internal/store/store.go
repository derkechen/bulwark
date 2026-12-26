// bbolt 持久化存储层
// 管理封禁记录、IP 信誉、文件游标、运行指标等持久化数据
package store

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// 存储桶名称定义
var (
	bucketBans      = []byte("bans")       // 封禁记录
	bucketReputation = []byte("reputation") // IP 信誉分
	bucketCursors   = []byte("cursors")    // 文件游标（增量读取位置）
	bucketMetrics   = []byte("metrics")    // 运行指标
	bucketConfig    = []byte("config")     // 动态配置（Web 面板修改）
	bucketWhitelist = []byte("whitelist")  // 运行时动态白名单（Web 面板管理）
)

// Store 持久化存储
type Store struct {
	db   *bolt.DB
	path string
}

// BanRecord 封禁记录
type BanRecord struct {
	IP        string    `json:"ip"`         // 被封禁的 IP
	Reason    string    `json:"reason"`     // 封禁原因
	Rule      string    `json:"rule"`       // 触发规则
	Score     int       `json:"score"`      // 触发时信誉分
	CreatedAt time.Time `json:"created_at"` // 封禁时间
	ExpiresAt time.Time `json:"expires_at"` // 过期时间（零值=永久）
	Count     int       `json:"count"`      // 累计触发次数
	Country   string    `json:"country"`    // 归属地国家
	Region    string    `json:"region"`     // 归属地地区
}

// WhitelistRecord 运行时动态白名单记录（Web 面板添加，持久化）
type WhitelistRecord struct {
	IP        string    `json:"ip"`         // IP 或 CIDR
	Reason    string    `json:"reason"`     // 加白原因
	CreatedAt time.Time `json:"created_at"` // 添加时间
}

// FileCursor 文件游标（记录日志文件读取位置）
type FileCursor struct {
	Path    string `json:"path"`     // 文件路径
	Inode   uint64 `json:"inode"`    // 文件 inode（检测轮转）
	Offset  int64  `json:"offset"`   // 已读取字节偏移
	Size    int64  `json:"size"`     // 上次已知文件大小
	ModTime int64  `json:"mod_time"` // 最后修改时间（Unix 秒）
}

// ReputationRecord IP 信誉记录
type ReputationRecord struct {
	IP         string    `json:"ip"`          // IP 地址
	Score      int       `json:"score"`       // 当前信誉分（0-100，越低越可疑）
	Events     int       `json:"events"`      // 累计事件数
	Bans       int       `json:"bans"`        // 累计封禁次数
	LastSeen   time.Time `json:"last_seen"`   // 最后活动时间
	FirstSeen  time.Time `json:"first_seen"`  // 首次出现时间
	UpdatedAt  time.Time `json:"updated_at"`  // 分数更新时间
}

// Open 打开（或创建）数据库
func Open(dataDir string) (*Store, error) {
	// 确保目录存在
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("创建数据目录失败: %w", err)
	}

	dbPath := filepath.Join(dataDir, "data.db")

	db, err := bolt.Open(dbPath, 0600, &bolt.Options{
		Timeout: 5 * time.Second, // 等待锁超时
	})
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败 [%s]: %w", dbPath, err)
	}

	// 初始化所有桶
	err = db.Update(func(tx *bolt.Tx) error {
		for _, bucket := range [][]byte{
			bucketBans, bucketReputation, bucketCursors, bucketMetrics, bucketConfig, bucketWhitelist,
		} {
			if _, err := tx.CreateBucketIfNotExists(bucket); err != nil {
				return fmt.Errorf("创建桶失败 [%s]: %w", string(bucket), err)
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}

	return &Store{db: db, path: dbPath}, nil
}

// Close 关闭数据库
func (s *Store) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// Path 返回数据库文件路径
func (s *Store) Path() string {
	return s.path
}

// Backup 生成数据库一致性快照到 destPath（在线备份，不阻塞写入）。
// 基于 bbolt 事务的 WriteTo，确保快照处于一致状态（可直接用于恢复）。
func (s *Store) Backup(destPath string) error {
	return s.db.View(func(tx *bolt.Tx) error {
		f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return fmt.Errorf("创建备份文件失败: %w", err)
		}
		defer f.Close()
		if _, err := tx.WriteTo(f); err != nil {
			return fmt.Errorf("写入备份失败: %w", err)
		}
		return f.Sync()
	})
}

// === 封禁记录操作 ===

// PutBan 写入封禁记录
func (s *Store) PutBan(record *BanRecord) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBans)
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return b.Put([]byte(record.IP), data)
	})
}

// GetBan 查询单条封禁记录
func (s *Store) GetBan(ip string) (*BanRecord, error) {
	var record BanRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBans)
		data := b.Get([]byte(ip))
		if data == nil {
			return fmt.Errorf("未找到封禁记录: %s", ip)
		}
		return json.Unmarshal(data, &record)
	})
	if err != nil {
		return nil, err
	}
	return &record, nil
}

// DeleteBan 删除封禁记录（解封）
func (s *Store) DeleteBan(ip string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketBans).Delete([]byte(ip))
	})
}

// ListBans 列出所有封禁记录
func (s *Store) ListBans() ([]*BanRecord, error) {
	var records []*BanRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBans)
		return b.ForEach(func(k, v []byte) error {
			var r BanRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return nil // 跳过损坏记录
			}
			records = append(records, &r)
			return nil
		})
	})
	return records, err
}

// CountBans 返回当前封禁总数
func (s *Store) CountBans() int {
	var count int
	s.db.View(func(tx *bolt.Tx) error {
		count = tx.Bucket(bucketBans).Stats().KeyN
		return nil
	})
	return count
}

// === 运行时白名单操作 ===

// PutWhitelist 写入动态白名单记录
func (s *Store) PutWhitelist(record *WhitelistRecord) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketWhitelist).Put([]byte(record.IP), data)
	})
}

// DeleteWhitelist 删除动态白名单记录
func (s *Store) DeleteWhitelist(ip string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketWhitelist).Delete([]byte(ip))
	})
}

// ListWhitelist 列出所有动态白名单记录
func (s *Store) ListWhitelist() ([]*WhitelistRecord, error) {
	var records []*WhitelistRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketWhitelist).ForEach(func(k, v []byte) error {
			var r WhitelistRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return nil // 跳过损坏记录
			}
			records = append(records, &r)
			return nil
		})
	})
	return records, err
}

// === 文件游标操作 ===

// PutCursor 保存文件游标
func (s *Store) PutCursor(cursor *FileCursor) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketCursors)
		data, err := json.Marshal(cursor)
		if err != nil {
			return err
		}
		return b.Put([]byte(cursor.Path), data)
	})
}

// GetCursor 读取文件游标
func (s *Store) GetCursor(path string) (*FileCursor, error) {
	var cursor FileCursor
	err := s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(bucketCursors).Get([]byte(path))
		if data == nil {
			return fmt.Errorf("未找到游标: %s", path)
		}
		return json.Unmarshal(data, &cursor)
	})
	if err != nil {
		return nil, err
	}
	return &cursor, nil
}

// ListCursors 列出所有文件游标
func (s *Store) ListCursors() ([]*FileCursor, error) {
	var cursors []*FileCursor
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCursors).ForEach(func(k, v []byte) error {
			var c FileCursor
			if err := json.Unmarshal(v, &c); err != nil {
				return nil
			}
			cursors = append(cursors, &c)
			return nil
		})
	})
	return cursors, err
}

// === 信誉记录操作 ===

// PutReputation 写入/更新信誉记录
func (s *Store) PutReputation(record *ReputationRecord) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketReputation).Put([]byte(record.IP), data)
	})
}

// GetReputation 查询信誉记录
func (s *Store) GetReputation(ip string) (*ReputationRecord, error) {
	var record ReputationRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(bucketReputation).Get([]byte(ip))
		if data == nil {
			return fmt.Errorf("未找到信誉记录: %s", ip)
		}
		return json.Unmarshal(data, &record)
	})
	if err != nil {
		return nil, err
	}
	return &record, nil
}

// ListReputation 列出所有信誉记录（观察列表需要）
func (s *Store) ListReputation() ([]*ReputationRecord, error) {
	var records []*ReputationRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketReputation).ForEach(func(k, v []byte) error {
			var r ReputationRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return nil // 跳过损坏记录
			}
			records = append(records, &r)
			return nil
		})
	})
	return records, err
}

// DeleteReputation 删除信誉记录
func (s *Store) DeleteReputation(ip string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketReputation).Delete([]byte(ip))
	})
}

// === 指标操作 ===

// PutMetric 写入运行指标
func (s *Store) PutMetric(key string, value uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		buf := make([]byte, 8)
		binary.BigEndian.PutUint64(buf, value)
		return tx.Bucket(bucketMetrics).Put([]byte(key), buf)
	})
}

// GetMetric 读取运行指标
func (s *Store) GetMetric(key string) (uint64, error) {
	var val uint64
	err := s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(bucketMetrics).Get([]byte(key))
		if data == nil {
			return fmt.Errorf("未找到指标: %s", key)
		}
		val = binary.BigEndian.Uint64(data)
		return nil
	})
	return val, err
}

// AllMetrics 读取全部运行指标（仪表盘需要）
func (s *Store) AllMetrics() map[string]uint64 {
	metrics := make(map[string]uint64)
	s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketMetrics).ForEach(func(k, v []byte) error {
			if len(v) == 8 {
				metrics[string(k)] = binary.BigEndian.Uint64(v)
			}
			return nil
		})
	})
	return metrics
}

// === 动态配置操作（Web 面板修改） ===

// PutConfigItem 写入动态配置项
func (s *Store) PutConfigItem(key, value string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketConfig).Put([]byte(key), []byte(value))
	})
}

// GetConfigItem 读取动态配置项
func (s *Store) GetConfigItem(key string) (string, error) {
	var val string
	err := s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(bucketConfig).Get([]byte(key))
		if data == nil {
			return fmt.Errorf("未找到配置项: %s", key)
		}
		val = string(data)
		return nil
	})
	return val, err
}
