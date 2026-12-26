// IP 信誉评分引擎
// 核心机制：
//  1. 每个 IP 初始信誉分 100（完全可信）
//  2. 恶意行为扣分，正常行为不加分（避免刷分）
//  3. 分数随时间衰减恢复（半衰期 24h，越久未活动越接近初始分）
//  4. 根据分数分级：可信 / 可疑 / 高危 / 封禁
package reputation

import (
	"math"
	"sync"
	"time"
)

// Level 信誉等级
type Level int

const (
	LevelTrusted   Level = iota // 可信（90-100）
	LevelSuspicious             // 可疑（60-89）
	LevelDangerous              // 高危（30-59）
	LevelBlock                  // 封禁（0-29）
)

// String 返回信誉等级的中文描述
func (l Level) String() string {
	switch l {
	case LevelTrusted:
		return "可信"
	case LevelSuspicious:
		return "可疑"
	case LevelDangerous:
		return "高危"
	case LevelBlock:
		return "封禁"
	default:
		return "未知"
	}
}

// 各类恶意行为的扣分值（可通过配置调整）
var penaltyTable = map[string]float64{
	"evil_path":    5.0,  // 访问恶意路径
	"brute_force":  8.0,  // 登录暴力破解
	"scan":         3.0,  // 高频扫描
	"4xx_flood":    1.0,  // 大量 4xx
	"5xx_flood":    1.5,  // 大量 5xx
	"sql_inject":   15.0, // SQL 注入尝试
	"xss":          15.0, // XSS 尝试
	"path_traverse": 20.0, // 路径穿越
	"exploit":      25.0, // 漏洞利用
	"protocol_violation": 10.0, // 协议违规
}

// Config 信誉评分配置
type Config struct {
	Enabled      bool          // 是否启用信誉评分
	HalfLife     time.Duration // 衰减半衰期（默认 24h）
	InitialScore float64       // 初始分数（默认 100）
	MinScore     float64       // 最低分数（默认 0）
	BlockLevel   Level         // 触发封禁的等级（默认 LevelBlock）
}

// DefaultConfig 返回默认信誉配置
func DefaultConfig() Config {
	return Config{
		Enabled:      true,
		HalfLife:     24 * time.Hour,
		InitialScore: 100,
		MinScore:     0,
		BlockLevel:   LevelBlock,
	}
}

// Record 单个 IP 的信誉记录
type Record struct {
	IP        string    // IP 地址
	score     float64   // 当前分数（扣分累积值，实际分数 = InitialScore - score，再经衰减）
	penalty   float64   // 累积扣分（未衰减）
	lastSeen  time.Time // 最后活动时间
	firstSeen time.Time // 首次出现时间
	events    int       // 累计事件数
	mu        sync.Mutex
}

// Scorer 信誉评分引擎
type Scorer struct {
	cfg     Config
	records map[string]*Record
	mu      sync.RWMutex
	nowFunc func() time.Time // 时间函数（便于测试注入）
}

// NewScorer 创建信誉评分引擎
func NewScorer(cfg Config) *Scorer {
	return &Scorer{
		cfg:     cfg,
		records: make(map[string]*Record),
		nowFunc: time.Now,
	}
}

// SetNowFunc 注入时间函数（仅用于测试）
func (s *Scorer) SetNowFunc(f func() time.Time) {
	s.nowFunc = f
}

// Penalty 对指定 IP 施加扣分（检测到恶意行为时调用）
// behavior 为行为类型（对应 penaltyTable 的键）
func (s *Scorer) Penalty(ip, behavior string) {
	if !s.cfg.Enabled {
		return
	}

	amount, ok := penaltyTable[behavior]
	if !ok {
		amount = 1.0 // 未知行为默认扣 1 分
	}

	rec := s.getOrCreate(ip)
	rec.mu.Lock()
	defer rec.mu.Unlock()

	rec.penalty += amount
	rec.events++
	rec.lastSeen = s.nowFunc()
}

// PenaltyCustom 施加自定义扣分
func (s *Scorer) PenaltyCustom(ip string, amount float64) {
	if !s.cfg.Enabled {
		return
	}
	rec := s.getOrCreate(ip)
	rec.mu.Lock()
	defer rec.mu.Unlock()

	rec.penalty += amount
	rec.events++
	rec.lastSeen = s.nowFunc()
}

// Score 获取 IP 当前信誉分（含时间衰减）
// 返回值范围 [MinScore, InitialScore]，越低越可疑
func (s *Scorer) Score(ip string) float64 {
	rec := s.getRecord(ip)
	if rec == nil {
		return s.cfg.InitialScore // 未知 IP 视为完全可信
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()

	return s.calcScore(rec)
}

// Level 获取 IP 当前信誉等级
func (s *Scorer) Level(ip string) Level {
	return scoreToLevel(s.Score(ip))
}

// ShouldBlock 判断 IP 是否应被封禁（信誉等级达到或差于封禁阈值）
// 注：等级枚举中 LevelTrusted=0（最好）→ LevelBlock=3（最差），
// 因此“应封禁”意味着当前等级 >= 封禁阈值等级。
func (s *Scorer) ShouldBlock(ip string) bool {
	return s.Level(ip) >= s.cfg.BlockLevel
}

// calcScore 计算衰减后的实际分数（调用方需持有 rec 锁）
// 衰减模型：penalty 随时间按半衰期指数衰减
//
//	decayedPenalty = penalty * 0.5^(elapsed / halfLife)
//	score = InitialScore - decayedPenalty
func (s *Scorer) calcScore(rec *Record) float64 {
	now := s.nowFunc()
	elapsed := now.Sub(rec.lastSeen)
	if elapsed < 0 {
		elapsed = 0
	}

	// 指数衰减：经过一个半衰期，扣分减半
	decayFactor := math.Pow(0.5, elapsed.Seconds()/s.cfg.HalfLife.Seconds())
	decayedPenalty := rec.penalty * decayFactor

	score := s.cfg.InitialScore - decayedPenalty
	if score < s.cfg.MinScore {
		score = s.cfg.MinScore
	}
	if score > s.cfg.InitialScore {
		score = s.cfg.InitialScore
	}
	return score
}

// scoreToLevel 将分数映射为信誉等级
func scoreToLevel(score float64) Level {
	switch {
	case score >= 90:
		return LevelTrusted
	case score >= 60:
		return LevelSuspicious
	case score >= 30:
		return LevelDangerous
	default:
		return LevelBlock
	}
}

// getOrCreate 获取或创建 IP 信誉记录
func (s *Scorer) getOrCreate(ip string) *Record {
	s.mu.RLock()
	rec, exists := s.records[ip]
	s.mu.RUnlock()
	if exists {
		return rec
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// 双重检查
	if rec, exists := s.records[ip]; exists {
		return rec
	}

	now := s.nowFunc()
	rec = &Record{
		IP:        ip,
		score:     s.cfg.InitialScore,
		firstSeen: now,
		lastSeen:  now,
	}
	s.records[ip] = rec
	return rec
}

// getRecord 获取已存在的记录（不创建）
func (s *Scorer) getRecord(ip string) *Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.records[ip]
}

// Snapshot 返回 IP 信誉快照（用于持久化和 Web 展示）
type Snapshot struct {
	IP        string    `json:"ip"`
	Score     float64   `json:"score"`
	Level     string    `json:"level"`
	Events    int       `json:"events"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// GetSnapshot 获取指定 IP 的信誉快照
func (s *Scorer) GetSnapshot(ip string) *Snapshot {
	rec := s.getRecord(ip)
	if rec == nil {
		return &Snapshot{IP: ip, Score: s.cfg.InitialScore, Level: LevelTrusted.String()}
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()

	score := s.calcScore(rec)
	return &Snapshot{
		IP:        ip,
		Score:     score,
		Level:     scoreToLevel(score).String(),
		Events:    rec.events,
		FirstSeen: rec.firstSeen,
		LastSeen:  rec.lastSeen,
	}
}

// Cleanup 清理长时间无活动且信誉已恢复的记录（释放内存）
func (s *Scorer) Cleanup(maxAge time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFunc()
	removed := 0
	for ip, rec := range s.records {
		rec.mu.Lock()
		// 衰减后分数已恢复到可信，且长时间无活动 → 清除
		score := s.calcScore(rec)
		idle := now.Sub(rec.lastSeen)
		rec.mu.Unlock()

		if score >= 90 && idle > maxAge {
			delete(s.records, ip)
			removed++
		}
	}
	return removed
}

// Count 返回当前跟踪的 IP 数量
func (s *Scorer) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}
