package game

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// State models a deterministic turn-based Ironman roguelike save state.
type State struct {
	Campaign   string   `json:"campaign"`
	Turn       uint64   `json:"turn"`
	RNGSeed    uint64   `json:"rng_seed"`
	HP         int      `json:"hp"`
	MaxHP      int      `json:"max_hp"`
	Gold       int      `json:"gold"`
	Floor      int      `json:"floor"`
	Alive      bool     `json:"alive"`
	Inventory  []string `json:"inventory"`
	LastEvent  string   `json:"last_event"`
	FogMapB64  string   `json:"fog_map_b64,omitempty"`
}

func NewState(campaign string, seed uint64, targetPayloadBytes int) *State {
	if seed == 0 {
		seed = 0x13523061deadbeef
	}
	s := &State{
		Campaign:  campaign,
		Turn:      1,
		RNGSeed:   seed,
		HP:        100,
		MaxHP:     100,
		Gold:      50,
		Floor:     1,
		Alive:     true,
		Inventory: []string{"iron_sword", "ration"},
		LastEvent: "campaign_started",
	}
	s.resizeMap(targetPayloadBytes)
	return s
}

func (s *State) nextRand() uint64 {
	// xorshift64* deterministic PRNG
	x := s.RNGSeed
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	s.RNGSeed = x
	return x * 0x2545F4914F6CDD1D
}

func (s *State) resizeMap(targetBytes int) {
	if targetBytes <= 512 {
		s.FogMapB64 = ""
		return
	}
	// Base64 expands 3 bytes -> 4 chars; leave ~300 bytes headroom for JSON fields.
	rawLen := ((targetBytes - 300) * 3) / 4
	if rawLen < 64 {
		rawLen = 64
	}
	buf := make([]byte, rawLen)
	// Fill deterministically from PRNG so payload is realistic, non-trivial entropy.
	seed := s.RNGSeed ^ (s.Turn << 32)
	for i := 0; i < len(buf); i += 8 {
		seed ^= seed >> 12
		seed ^= seed << 25
		seed ^= seed >> 27
		v := seed * 0x2545F4914F6CDD1D
		for j := 0; j < 8 && i+j < len(buf); j++ {
			buf[i+j] = byte(v >> (8 * j))
		}
	}
	s.FogMapB64 = base64.RawStdEncoding.EncodeToString(buf)
}

// Step advances the Ironman simulation by one turn and returns whether this turn is a critical checkpoint.
func (s *State) Step(targetPayloadBytes int) (checkpoint bool) {
	s.Turn++
	roll := s.nextRand() % 100
	switch {
	case roll < 15:
		dmg := int(10 + (s.nextRand() % 20))
		s.HP -= dmg
		if s.HP <= 0 {
			s.HP = 0
			s.Alive = false
			s.LastEvent = fmt.Sprintf("fatal_ambush_dmg_%d", dmg)
			checkpoint = true
		} else {
			s.LastEvent = fmt.Sprintf("trap_dmg_%d", dmg)
		}
	case roll < 40:
		loot := int(15 + (s.nextRand() % 45))
		s.Gold += loot
		s.LastEvent = fmt.Sprintf("chest_gold_%d", loot)
	case roll < 50:
		s.Floor++
		s.HP = min(s.MaxHP, s.HP+15)
		s.LastEvent = fmt.Sprintf("descended_floor_%d", s.Floor)
		checkpoint = true
	default:
		s.LastEvent = fmt.Sprintf("explored_sector_%d", s.Turn)
	}
	if !s.Alive {
		// Respawn clone only for long synthetic benchmark runs so HP stays bounded if caller keeps stepping.
		s.HP = s.MaxHP
		s.Alive = true
	}
	if targetPayloadBytes > 0 {
		s.resizeMap(targetPayloadBytes)
	}
	return checkpoint
}

func (s *State) Marshal() ([]byte, error) {
	return json.Marshal(s)
}

func UnmarshalState(data []byte) (*State, error) {
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}
