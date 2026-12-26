// IP 信誉评分引擎单元测试
// 验证：扣分、衰减恢复、等级映射、封禁判定
package reputation

import (
	"testing"
	"time"
)

// newTestScorer 创建测试用评分器（固定初始时间）
func newTestScorer() (*Scorer, *time.Time) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	current := now
	s := NewScorer(DefaultConfig())
	s.SetNowFunc(func() time.Time { return current })
	return s, &current
}

// TestInitialScore 测试新 IP 初始信誉分为满分
func TestInitialScore(t *testing.T) {
	s, _ := newTestScorer()

	score := s.Score("1.2.3.4")
	if score != 100 {
		t.Errorf("新 IP 初始分应为 100, 得到 %f", score)
	}
	if s.Level("1.2.3.4") != LevelTrusted {
		t.Errorf("新 IP 应为可信级, 得到 %s", s.Level("1.2.3.4"))
	}
}

// TestPenaltyReducesScore 测试扣分降低信誉分
func TestPenaltyReducesScore(t *testing.T) {
	s, _ := newTestScorer()

	// 施加 SQL 注入扣分（15 分）
	s.Penalty("1.2.3.4", "sql_inject")

	score := s.Score("1.2.3.4")
	if score >= 100 {
		t.Errorf("扣分后信誉分应下降, 得到 %f", score)
	}
	if score != 85 {
		t.Errorf("扣 15 分后应为 85, 得到 %f", score)
	}
}

// TestLevelMapping 测试分数到等级的映射
func TestLevelMapping(t *testing.T) {
	tests := []struct {
		score float64
		level Level
	}{
		{100, LevelTrusted},
		{95, LevelTrusted},
		{90, LevelTrusted},
		{89, LevelSuspicious},
		{60, LevelSuspicious},
		{59, LevelDangerous},
		{30, LevelDangerous},
		{29, LevelBlock},
		{0, LevelBlock},
	}

	for _, tt := range tests {
		level := scoreToLevel(tt.score)
		if level != tt.level {
			t.Errorf("分数 %f 应映射为 %s, 得到 %s", tt.score, tt.level, level)
		}
	}
}

// TestDecayRecoversScore 测试时间衰减恢复信誉分
func TestDecayRecoversScore(t *testing.T) {
	s, current := newTestScorer()

	// 施加 40 分扣分 → 信誉分 60
	s.PenaltyCustom("1.2.3.4", 40)
	if score := s.Score("1.2.3.4"); score != 60 {
		t.Fatalf("扣分后应为 60, 得到 %f", score)
	}

	// 经过一个半衰期（24h），扣分应减半 → 100 - 20 = 80
	*current = current.Add(24 * time.Hour)
	score := s.Score("1.2.3.4")
	if score < 79 || score > 81 {
		t.Errorf("一个半衰期后应恢复到约 80, 得到 %f", score)
	}

	// 经过两个半衰期（48h），扣分应减到 1/4 → 100 - 10 = 90
	*current = current.Add(24 * time.Hour)
	score = s.Score("1.2.3.4")
	if score < 89 || score > 91 {
		t.Errorf("两个半衰期后应恢复到约 90, 得到 %f", score)
	}
}

// TestShouldBlock 测试封禁判定
func TestShouldBlock(t *testing.T) {
	s, _ := newTestScorer()

	// 大量扣分使信誉分跌破封禁线（< 30）
	s.PenaltyCustom("1.2.3.4", 80)

	if !s.ShouldBlock("1.2.3.4") {
		t.Errorf("扣 80 分后应判定为封禁, 实际分数 %f", s.Score("1.2.3.4"))
	}

	// 正常 IP 不应封禁
	if s.ShouldBlock("5.6.7.8") {
		t.Errorf("正常 IP 不应判定为封禁")
	}
}

// TestMinScoreFloor 测试分数不会低于下限
func TestMinScoreFloor(t *testing.T) {
	s, _ := newTestScorer()

	// 巨额扣分
	s.PenaltyCustom("1.2.3.4", 1000)

	score := s.Score("1.2.3.4")
	if score < 0 {
		t.Errorf("信誉分不应低于 0, 得到 %f", score)
	}
	if score != 0 {
		t.Errorf("巨额扣分后应触底为 0, 得到 %f", score)
	}
}

// TestUnknownBehaviorDefaultPenalty 测试未知行为默认扣分
func TestUnknownBehaviorDefaultPenalty(t *testing.T) {
	s, _ := newTestScorer()

	s.Penalty("1.2.3.4", "unknown_behavior_xyz")

	score := s.Score("1.2.3.4")
	if score != 99 {
		t.Errorf("未知行为应默认扣 1 分(→99), 得到 %f", score)
	}
}

// TestSnapshot 测试信誉快照
func TestSnapshot(t *testing.T) {
	s, _ := newTestScorer()

	s.PenaltyCustom("1.2.3.4", 50)
	snap := s.GetSnapshot("1.2.3.4")

	if snap.IP != "1.2.3.4" {
		t.Errorf("快照 IP 错误: %s", snap.IP)
	}
	if snap.Score != 50 {
		t.Errorf("快照分数应为 50, 得到 %f", snap.Score)
	}
	if snap.Level != LevelDangerous.String() {
		t.Errorf("快照等级应为高危, 得到 %s", snap.Level)
	}
	if snap.Events != 1 {
		t.Errorf("快照事件数应为 1, 得到 %d", snap.Events)
	}
}

// TestDisabledScorer 测试禁用时不扣分
func TestDisabledScorer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = false
	s := NewScorer(cfg)

	s.Penalty("1.2.3.4", "sql_inject")

	if score := s.Score("1.2.3.4"); score != 100 {
		t.Errorf("禁用时不应扣分, 得到 %f", score)
	}
}

// TestCleanup 测试清理已恢复且空闲的记录
func TestCleanup(t *testing.T) {
	s, current := newTestScorer()

	// 轻微扣分（会随时间恢复到可信）
	s.PenaltyCustom("1.2.3.4", 5)

	// 推进 3 天（远超半衰期，分数已恢复到接近 100）
	*current = current.Add(72 * time.Hour)

	removed := s.Cleanup(24 * time.Hour)
	if removed != 1 {
		t.Errorf("应清理 1 条已恢复记录, 实际清理 %d", removed)
	}
	if s.Count() != 0 {
		t.Errorf("清理后记录数应为 0, 得到 %d", s.Count())
	}
}

// TestConcurrentAccess 测试并发安全
func TestConcurrentAccess(t *testing.T) {
	s, _ := newTestScorer()

	done := make(chan bool)
	// 并发扣分
	for i := 0; i < 10; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				s.Penalty("1.2.3.4", "scan")
				s.Score("1.2.3.4")
			}
			done <- true
		}()
	}
	// 等待所有 goroutine 完成
	for i := 0; i < 10; i++ {
		<-done
	}

	// 1000 次 scan 扣分（每次 3 分）应触底为 0
	if score := s.Score("1.2.3.4"); score != 0 {
		t.Errorf("大量扣分后应触底为 0, 得到 %f", score)
	}
}
