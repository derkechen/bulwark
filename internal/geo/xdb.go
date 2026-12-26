// ip2region xdb 离线 IP 归属地查询引擎（IPv4）
// 自包含实现 ip2region v2 xdb 二进制格式，零外部依赖。
//
// xdb 格式布局：
//   Header(256B) | VectorIndex(256*256*8=512KiB) | IndexSegment(14B/块) | DataBlock
//
// 查询流程（O(log n) 二分）：
//  1. 取 IP 前两字节定位 vector index 段 → 得到索引区间 [startPtr, endPtr]
//  2. 在索引区间内二分查找匹配 IP 的索引块
//  3. 读取数据块得到归属地字符串 "国家|区域|省份|城市|ISP"
package geo

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
)

const (
	headerLen     = 256              // 头部长度
	vectorLen     = 256 * 256 * 8    // 向量索引长度（512 KiB）
	indexBlockLen = 14               // 单个索引块长度
	vectorOffset  = headerLen        // 向量索引起始偏移
)

// Searcher xdb 查询器
type Searcher struct {
	content []byte // 整个 xdb 文件内容（memory 缓存模式）
	vIndex  []byte // 向量索引切片（指向 content，便于快速访问）
}

// Region IP 归属地信息
type Region struct {
	Country  string // 国家
	Region   string // 区域（如 华东）
	Province string // 省份
	City     string // 城市
	ISP      string // 运营商
	Raw      string // 原始字符串
}

// NewSearcher 从 xdb 文件创建查询器（整个文件加载进内存）
func NewSearcher(xdbPath string) (*Searcher, error) {
	data, err := os.ReadFile(xdbPath)
	if err != nil {
		return nil, fmt.Errorf("读取 xdb 文件失败: %w", err)
	}
	if len(data) < headerLen+vectorLen {
		return nil, fmt.Errorf("xdb 文件过小或格式错误: %d 字节", len(data))
	}

	return &Searcher{
		content: data,
		vIndex:  data[vectorOffset : vectorOffset+vectorLen],
	}, nil
}

// NewSearcherFromBuffer 从内存字节创建查询器（用于自动更新后热替换）
func NewSearcherFromBuffer(data []byte) (*Searcher, error) {
	if len(data) < headerLen+vectorLen {
		return nil, fmt.Errorf("xdb 数据过小或格式错误: %d 字节", len(data))
	}
	return &Searcher{
		content: data,
		vIndex:  data[vectorOffset : vectorOffset+vectorLen],
	}, nil
}

// Search 查询 IP 归属地
func (s *Searcher) Search(ip string) (*Region, error) {
	ipBytes := net.ParseIP(ip)
	if ipBytes == nil {
		return nil, fmt.Errorf("无效 IP 地址: %s", ip)
	}
	// 仅支持 IPv4（xdb v2 格式）
	v4 := ipBytes.To4()
	if v4 == nil {
		return nil, fmt.Errorf("xdb 仅支持 IPv4，收到 IPv6: %s", ip)
	}

	// IP 转 uint32（大端序，即 IP 的自然整数值）
	ipVal := binary.BigEndian.Uint32(v4)

	// 1. 定位向量索引段
	il0 := int(v4[0]) // 第一字节
	il1 := int(v4[1]) // 第二字节
	idx := il0*256 + il1
	vOff := idx * 8
	if vOff+8 > len(s.vIndex) {
		return nil, fmt.Errorf("向量索引越界: %d", vOff)
	}
	startPtr := binary.LittleEndian.Uint32(s.vIndex[vOff:])
	endPtr := binary.LittleEndian.Uint32(s.vIndex[vOff+4:])

	if startPtr == 0 || endPtr == 0 || endPtr < startPtr {
		return nil, fmt.Errorf("无匹配的索引段: ip=%s", ip)
	}

	// 2. 索引段内二分查找
	dataPtr, dataLen, err := s.binarySearch(startPtr, endPtr, ipVal)
	if err != nil {
		return nil, err
	}

	// 3. 读取数据块
	start := int(dataPtr)
	end := start + int(dataLen)
	if end > len(s.content) {
		return nil, fmt.Errorf("数据块越界: ptr=%d len=%d", dataPtr, dataLen)
	}
	raw := string(s.content[start:end])
	return parseRegion(raw), nil
}

// binarySearch 在索引段 [startPtr, endPtr] 内二分查找 IP
func (s *Searcher) binarySearch(startPtr, endPtr, ipVal uint32) (dataPtr uint32, dataLen uint16, err error) {
	low, high := startPtr, endPtr
	for low <= high {
		mid := low + ((high-low)/indexBlockLen/2)*indexBlockLen
		if mid < startPtr || int(mid)+indexBlockLen > len(s.content) {
			break
		}
		block := s.content[mid : mid+indexBlockLen]
		sIP := binary.LittleEndian.Uint32(block[0:4])
		eIP := binary.LittleEndian.Uint32(block[4:8])

		if ipVal < sIP {
			// 目标在左半段
			if mid == startPtr {
				break
			}
			high = mid - indexBlockLen
		} else if ipVal > eIP {
			// 目标在右半段
			low = mid + indexBlockLen
		} else {
			// 命中：ipVal 在 [sIP, eIP] 区间内
			dataLen = binary.LittleEndian.Uint16(block[8:10])
			dataPtr = binary.LittleEndian.Uint32(block[10:14])
			return dataPtr, dataLen, nil
		}
	}
	return 0, 0, fmt.Errorf("未找到匹配的索引块: ipVal=%d", ipVal)
}

// parseRegion 解析归属地字符串 "国家|区域|省份|城市|ISP"
func parseRegion(raw string) *Region {
	r := &Region{Raw: raw}
	parts := strings.Split(raw, "|")
	// 各字段可能为 "0"（表示无数据）
	get := func(i int) string {
		if i < len(parts) {
			v := strings.TrimSpace(parts[i])
			if v == "0" || v == "" {
				return ""
			}
			return v
		}
		return ""
	}
	r.Country = get(0)
	r.Region = get(1)
	r.Province = get(2)
	r.City = get(3)
	r.ISP = get(4)
	return r
}

// Country 返回国家名（未知时返回空串）
func (r *Region) CountryOrEmpty() string {
	if r == nil {
		return ""
	}
	return r.Country
}

// String 返回可读的归属地描述
func (r *Region) String() string {
	if r == nil || r.Raw == "" {
		return "未知"
	}
	parts := []string{r.Country, r.Province, r.City, r.ISP}
	var nonEmpty []string
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	if len(nonEmpty) == 0 {
		return "未知"
	}
	return strings.Join(nonEmpty, " ")
}

// Close 释放资源（memory 模式下无需操作，保留接口兼容）
func (s *Searcher) Close() error {
	s.content = nil
	s.vIndex = nil
	return nil
}
