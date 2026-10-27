package dns

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type cacheItem struct {
	key        string
	response   []byte
	insertedAt time.Time
	ttlMs      int
}

type DnsCache struct {
	mu         sync.Mutex
	cacheMap   map[string]*list.Element
	lruList    *list.List
	maxSize    int
	defaultTtl int // in milliseconds
}

func NewDnsCache(maxSize int, defaultTtlMs int) *DnsCache {
	if maxSize <= 0 {
		maxSize = 1024
	}
	return &DnsCache{
		cacheMap:   make(map[string]*list.Element),
		lruList:    list.New(),
		maxSize:    maxSize,
		defaultTtl: defaultTtlMs,
	}
}

func (c *DnsCache) GenerateCacheKey(questions []ParsedQuestion) string {
	var rawParts []string
	for _, q := range questions {
		normName := strings.ToLower(strings.TrimRight(strings.TrimSpace(q.Name), "."))
		rawParts = append(rawParts, fmt.Sprintf("%s:%d", hex.EncodeToString([]byte(normName)), q.Type))
	}
	sort.Strings(rawParts)
	raw := strings.Join(rawParts, "|")
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func (c *DnsCache) Get(key string) ([]byte, int, bool) {
	if c.defaultTtl <= 0 {
		return nil, 0, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.cacheMap[key]
	if !ok {
		return nil, 0, false
	}

	item := elem.Value.(*cacheItem)
	elapsed := int(time.Since(item.insertedAt).Milliseconds())
	if elapsed >= c.defaultTtl {
		c.lruList.Remove(elem)
		delete(c.cacheMap, key)
		return nil, 0, false
	}

	// Move to back (most recently used)
	c.lruList.MoveToBack(elem)

	remainingTtlMs := c.defaultTtl - elapsed
	remainingSeconds := remainingTtlMs / 1000
	if remainingSeconds <= 0 {
		remainingSeconds = 1
	}

	// Rewrite response TTL
	rewritten := c.rewriteResponseTtl(item.response, uint32(remainingSeconds))
	return rewritten, remainingTtlMs, true
}

func (c *DnsCache) Put(key string, response []byte) {
	if c.defaultTtl <= 0 || len(response) < 12 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	remainingSeconds := c.defaultTtl / 1000
	if remainingSeconds <= 0 {
		remainingSeconds = 1
	}
	modified := c.rewriteResponseTtl(response, uint32(remainingSeconds))

	// If key already exists, update it
	if elem, ok := c.cacheMap[key]; ok {
		item := elem.Value.(*cacheItem)
		item.response = modified
		item.insertedAt = time.Now()
		item.ttlMs = c.defaultTtl
		c.lruList.MoveToBack(elem)
		return
	}

	// Evict oldest until within maxSize
	for c.lruList.Len() >= c.maxSize {
		oldest := c.lruList.Front()
		if oldest == nil {
			break
		}
		oldestItem := oldest.Value.(*cacheItem)
		delete(c.cacheMap, oldestItem.key)
		c.lruList.Remove(oldest)
	}

	item := &cacheItem{
		key:        key,
		response:   modified,
		insertedAt: time.Now(),
		ttlMs:      c.defaultTtl,
	}
	elem := c.lruList.PushBack(item)
	c.cacheMap[key] = elem
}

func (c *DnsCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lruList.Len()
}

func (c *DnsCache) skipQuestionSection(buffer []byte, offset int) int {
	saved := offset
	for offset < len(buffer) {
		length := buffer[offset]
		if length == 0 {
			offset++
			break
		}
		if (length & 0xc0) == 0xc0 {
			if offset+1 >= len(buffer) {
				return saved
			}
			offset += 2
			break
		}
		if offset+1+int(length) > len(buffer) {
			return saved
		}
		offset += 1 + int(length)
	}
	if offset+4 > len(buffer) {
		return saved
	}
	return offset + 4
}

func (c *DnsCache) rewriteResponseTtl(response []byte, newTtl uint32) []byte {
	if len(response) < 12 {
		return response
	}

	result := make([]byte, len(response))
	copy(result, response)

	qdcount := binary.BigEndian.Uint16(response[4:6])
	offset := 12

	for i := 0; i < int(qdcount); i++ {
		nextOffset := c.skipQuestionSection(response, offset)
		if nextOffset == offset {
			break
		}
		offset = nextOffset
	}

	ancount := binary.BigEndian.Uint16(response[6:8])
	for i := 0; i < int(ancount) && offset < len(response); i++ {
		// Safely skip the domain name, Type, and Class using skipQuestionSection
		ttlOffset := c.skipQuestionSection(response, offset)
		if ttlOffset == offset || ttlOffset+4 > len(response) {
			break
		}

		binary.BigEndian.PutUint32(result[ttlOffset:], newTtl)

		rdLengthOffset := ttlOffset + 4
		if rdLengthOffset+2 > len(response) {
			break
		}
		rdlength := binary.BigEndian.Uint16(response[rdLengthOffset:])
		if rdLengthOffset+2+int(rdlength) > len(response) {
			break
		}
		offset = rdLengthOffset + 2 + int(rdlength) // skip TTL, rdlength and rdata
	}

	return result
}
