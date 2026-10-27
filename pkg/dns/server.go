package dns

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"ottergate/pkg/audit"
	"ottergate/pkg/config"
	"ottergate/pkg/firewall"
)

type DevDnsServer struct {
	mu           sync.RWMutex
	cfg          *config.ServerConfig
	cache        *DnsCache
	dnsCacheTtl  int
	dnsCacheSize int
}

func NewDevDnsServer(cfg *config.ServerConfig) *DevDnsServer {
	return &DevDnsServer{
		cfg:          cfg,
		cache:        NewDnsCache(cfg.DnsCacheMaxSize, cfg.DnsCacheTtlMs),
		dnsCacheTtl:  cfg.DnsCacheTtlMs,
		dnsCacheSize: cfg.DnsCacheMaxSize,
	}
}

func (s *DevDnsServer) UpdateConfig(newCfg *config.ServerConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = newCfg
	s.cache = NewDnsCache(newCfg.DnsCacheMaxSize, newCfg.DnsCacheTtlMs)
	s.dnsCacheTtl = newCfg.DnsCacheTtlMs
	s.dnsCacheSize = newCfg.DnsCacheMaxSize
}

func (s *DevDnsServer) normalizeHost(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func (s *DevDnsServer) IsLocalHost(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := config.FindSpecificHostConfig(s.cfg, name)
	return ok
}

func (s *DevDnsServer) findHostConfig(normalizedName string) (config.HostConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return config.FindHostConfig(s.cfg, normalizedName)
}

func (s *DevDnsServer) toTypeNumber(recordType string) uint16 {
	switch strings.ToUpper(recordType) {
	case "A":
		return config.DnsTypeA
	case "AAAA":
		return config.DnsTypeAAAA
	case "CNAME":
		return config.DnsTypeCNAME
	case "TXT":
		return config.DnsTypeTXT
	case "MX":
		return config.DnsTypeMX
	case "NS":
		return config.DnsTypeNS
	case "SRV":
		return config.DnsTypeSRV
	case "PTR":
		return config.DnsTypePTR
	default:
		return 0
	}
}

func (s *DevDnsServer) toTypeString(t uint16) string {
	switch t {
	case config.DnsTypeA:
		return "A"
	case config.DnsTypeAAAA:
		return "AAAA"
	case config.DnsTypeCNAME:
		return "CNAME"
	case config.DnsTypeTXT:
		return "TXT"
	case config.DnsTypeMX:
		return "MX"
	case config.DnsTypeNS:
		return "NS"
	case config.DnsTypeSRV:
		return "SRV"
	case config.DnsTypePTR:
		return "PTR"
	case config.DnsTypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func (s *DevDnsServer) buildSingleAnswer(r config.DnsRecord) []byte {
	var rdata []byte

	switch r.Type {
	case "A":
		rdata = EncodeARecord(r.Address)
	case "AAAA":
		rdata = EncodeAAAARecord(r.Address)
	case "CNAME":
		rdata = EncodeCNAME(r.Target)
	case "TXT":
		rdata = EncodeTXT(r.Data)
	case "MX":
		pri := uint16(0)
		if r.Priority != nil {
			pri = uint16(*r.Priority)
		}
		rdata = EncodeMX(pri, r.Exchange)
	case "NS":
		rdata = EncodeNS(r.Target)
	case "SRV":
		pri := uint16(0)
		if r.Priority != nil {
			pri = uint16(*r.Priority)
		}
		w := uint16(0)
		if r.Weight != nil {
			w = uint16(*r.Weight)
		}
		p := uint16(0)
		if r.Port != nil {
			p = uint16(*r.Port)
		}
		rdata = EncodeSRV(pri, w, p, r.Target)
	case "PTR":
		rdata = EncodePTR(r.Target)
	}

	if rdata == nil {
		return nil
	}

	ttl := uint32(300)
	if s.cfg != nil && s.cfg.DnsCacheTtlMs > 0 {
		ttl = uint32(s.cfg.DnsCacheTtlMs / 1000)
		if ttl == 0 {
			ttl = 1
		}
	}

	entry := make([]byte, 10+len(rdata))
	binary.BigEndian.PutUint16(entry[0:2], s.toTypeNumber(r.Type))
	binary.BigEndian.PutUint16(entry[2:4], config.DnsClassIn)
	binary.BigEndian.PutUint32(entry[4:8], ttl)
	binary.BigEndian.PutUint16(entry[8:10], uint16(len(rdata)))
	copy(entry[10:], rdata)

	return entry
}

func (s *DevDnsServer) buildAnswers(hostConfig config.HostConfig, recordType uint16, cfg *config.ServerConfig) [][]byte {
	var answers [][]byte
	var cnameAnswers [][]byte
	for _, r := range hostConfig.Records {
		if r.Type == "AAAA" && !config.IsIpv6Enabled(cfg) {
			continue
		}
		tNum := s.toTypeNumber(r.Type)
		if tNum == recordType || recordType == config.DnsTypeANY {
			ans := s.buildSingleAnswer(r)
			if ans != nil {
				answers = append(answers, ans)
			}
		} else if tNum == config.DnsTypeCNAME {
			ans := s.buildSingleAnswer(r)
			if ans != nil {
				cnameAnswers = append(cnameAnswers, ans)
			}
		}
	}
	if len(answers) == 0 && len(cnameAnswers) > 0 {
		return cnameAnswers
	}
	return answers
}

func (s *DevDnsServer) GenerateErrorResponse(query []byte, rcode int) []byte {
	if len(query) < 12 {
		return nil
	}
	id := binary.BigEndian.Uint16(query[0:2])
	flags := binary.BigEndian.Uint16(query[2:4])
	questions := ExtractQuestions(query)

	return BuildResponsePacket(id, flags, rcode, questions, nil)
}

func BuildResponsePacket(id uint16, flags uint16, rcode int, questions []ParsedQuestion, answerBuffers [][]byte) []byte {
	encoder := NewDnsWireFormat(nil)

	combinedFlags := (flags &^ 0x800f) | config.FlagQR | config.FlagAA | uint16(rcode & 0x0f)

	encoder.WriteUint16(id)
	encoder.WriteUint16(combinedFlags)
	encoder.WriteUint16(uint16(len(questions)))

	answerCountOffset := encoder.Offset
	encoder.WriteUint16(0)
	encoder.WriteUint16(0)
	encoder.WriteUint16(0)

	type offsetTracker struct {
		name   string
		offset uint16
	}
	var trackedOffsets []offsetTracker

	for _, q := range questions {
		currentOffset := uint16(encoder.Offset)
		trackedOffsets = append(trackedOffsets, offsetTracker{name: strings.ToLower(q.Name), offset: currentOffset})
		encoder.WriteDomainName(q.Name)
		encoder.WriteUint16(q.Type)
		encoder.WriteUint16(config.DnsClassIn)
	}

	var ancount uint16
	for _, ans := range answerBuffers {
		if len(ans) < 10 {
			continue
		}
		
		targetQuestionIndex := 0
		if len(questions) > 1 {
			targetQuestionIndex = int(ancount)
			if targetQuestionIndex >= len(questions) {
				targetQuestionIndex = len(questions) - 1
			}
		}

		matchedOffset := uint16(12)
		if targetQuestionIndex >= 0 && targetQuestionIndex < len(trackedOffsets) {
			matchedOffset = trackedOffsets[targetQuestionIndex].offset
		}

		pointerValue := uint16(0xc000) | matchedOffset
		encoder.WriteUint16(pointerValue)
		encoder.WriteBytes(ans)
		ancount++
	}

	binary.BigEndian.PutUint16(encoder.Buf[answerCountOffset:], ancount)
	return encoder.Finish()
}

func BuildNoErrorResponse(id uint16, flags uint16, questions []ParsedQuestion) []byte {
	return BuildResponsePacket(id, flags, config.DnsRcodeNoError, questions, nil)
}

func (s *DevDnsServer) Resolve(query []byte, sourceIp string) (res []byte) {
	defer func() {
		if r := recover(); r != nil {
			audit.Logger.Error(fmt.Sprintf("DNS Resolve panic recovered: %v", r))
			if len(query) >= 12 {
				res = s.GenerateErrorResponse(query, config.DnsRcodeServFail)
			}
		}
	}()
	if len(query) < 12 {
		return nil
	}

	flags := binary.BigEndian.Uint16(query[2:4])

	// Discard if already a response packet (QR bit set)
	if (flags & 0x8000) != 0 {
		return nil
	}

	// Reject unsupported opcodes with RCODE 4 (Not Implemented) per RFC 1035
	opcode := (flags >> 11) & 0x0f
	if opcode != config.DnsOpcodeQuery {
		return s.GenerateErrorResponse(query, config.DnsRcodeNotImp)
	}

	qdcount := binary.BigEndian.Uint16(query[4:6])
	ancount := binary.BigEndian.Uint16(query[6:8])
	nscount := binary.BigEndian.Uint16(query[8:10])

	if qdcount == 0 || ancount > 0 || nscount > 0 {
		return nil
	}

	questions := ExtractQuestions(query)
	var logQuestions []struct {
		Name string
		Type string
	}
	for _, q := range questions {
		logQuestions = append(logQuestions, struct {
			Name string
			Type string
		}{Name: q.Name, Type: s.toTypeString(q.Type)})
	}

	s.mu.RLock()
	currCfg := s.cfg
	s.mu.RUnlock()

	effCfg := config.GetEffectiveConfig(currCfg, sourceIp)
	fw := effCfg.Firewall
	fallbackDns := effCfg.FallbackDns

	cacheKey := s.cache.GenerateCacheKey(questions)
	if len(effCfg.Clients) > 0 {
		cacheKey += "@" + sourceIp
	}
	if cachedBytes, _, ok := s.cache.Get(cacheKey); ok {
		cachedRcode := int(binary.BigEndian.Uint16(cachedBytes[2:4]) & 0xf)
		isLocal := len(logQuestions) > 0 && s.IsLocalHost(logQuestions[0].Name)
		audit.Logger.DNS(sourceIp, logQuestions, cachedRcode, true, ParseResolvedIpv4s(cachedBytes), isLocal)

		responseCopy := make([]byte, len(cachedBytes))
		copy(responseCopy, cachedBytes)
		if len(query) >= 2 {
			responseCopy[0] = query[0]
			responseCopy[1] = query[1]
		}
		// Echo client's question section to preserve query casing
		qEnd := s.cache.skipQuestionSection(query, 12)
		cEnd := s.cache.skipQuestionSection(cachedBytes, 12)
		if qEnd > 12 && qEnd == cEnd && qEnd <= len(query) && qEnd <= len(responseCopy) {
			copy(responseCopy[12:qEnd], query[12:qEnd])
		}
		return responseCopy
	}

	if len(questions) == 0 {
		return s.GenerateErrorResponse(query, config.DnsRcodeNxDomain)
	}

	for _, q := range questions {
		if firewall.Engine.EvaluateDomain(q.Name, fw) == "DENY" {
			audit.Logger.Firewall(sourceIp, q.Name, "DENY", "Domain Blocked")
			return s.GenerateErrorResponse(query, config.DnsRcodeRefused)
		}
	}

	var answers [][]byte
	hasAnyMatch := false
	allQuestionsUnknown := true

	for _, q := range questions {
		normalizedName := s.normalizeHost(q.Name)
		hostConfig, ok := config.FindHostConfig(effCfg, normalizedName)
		if !ok {
			continue
		}

		allQuestionsUnknown = false
		recordAnswers := s.buildAnswers(hostConfig, q.Type, effCfg)
		if len(recordAnswers) > 0 {
			answers = append(answers, recordAnswers...)
			hasAnyMatch = true
		}
	}

	if !hasAnyMatch && allQuestionsUnknown {
		if fallbackDns == "" {
			resp := s.GenerateErrorResponse(query, config.DnsRcodeNxDomain)
			s.cache.Put(cacheKey, resp)
			isLocal := len(logQuestions) > 0 && s.IsLocalHost(logQuestions[0].Name)
			audit.Logger.DNS(sourceIp, logQuestions, config.DnsRcodeNxDomain, false, nil, isLocal)
			return resp
		}

		return nil
	}

	id := binary.BigEndian.Uint16(query[0:2])

	if len(answers) > 0 {
		resp := BuildResponsePacket(id, flags, config.DnsRcodeNoError, questions, answers)
		s.cache.Put(cacheKey, resp)
		isLocal := len(logQuestions) > 0 && s.IsLocalHost(logQuestions[0].Name)
		audit.Logger.DNS(sourceIp, logQuestions, config.DnsRcodeNoError, false, ParseResolvedIpv4s(resp), isLocal)
		return resp
	}

	if !allQuestionsUnknown {
		resp := BuildNoErrorResponse(id, flags, questions)
		s.cache.Put(cacheKey, resp)
		isLocal := len(logQuestions) > 0 && s.IsLocalHost(logQuestions[0].Name)
		audit.Logger.DNS(sourceIp, logQuestions, config.DnsRcodeNoError, false, nil, isLocal)
		return resp
	}

	return nil
}

func (s *DevDnsServer) HasRecord(name string, qtype uint16) bool {
	normalizedName := s.normalizeHost(name)
	hostConfig, ok := s.findHostConfig(normalizedName)
	if !ok {
		return false
	}

	for _, r := range hostConfig.Records {
		if s.toTypeNumber(r.Type) == qtype || qtype == config.DnsTypeANY {
			return true
		}
	}
	return false
}
