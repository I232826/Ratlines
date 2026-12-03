package pair

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// Short codes: five words and three numbers (1 to 100), to read out or
// type ("maple otter river quartz lantern 47 9 100"), instead of the long
// code. About 75 bits: 5 × 11 for the words (BIP-39's English list, where
// the first four letters of a word are enough), 3 × 6.6 for the numbers.
//
// The short code is the secret: from it come, slowly (Argon2id), a name
// to look the long code up by and a key it's encrypted with. Whoever sees
// the name or the ciphertext learns nothing without the code itself.

//go:embed words/bip39-english.txt
var wordList string

var (
	wordsOnce sync.Once
	words     []string
	wordIndex map[string]int // full words and their first four letters
)

func loadWords() {
	wordsOnce.Do(func() {
		words = strings.Fields(wordList)
		wordIndex = make(map[string]int, 2*len(words))
		for i, w := range words {
			wordIndex[w] = i
			if len(w) > 4 {
				wordIndex[w[:4]] = i
			}
		}
	})
}

// Short is a short code.
type Short struct {
	Words [5]int // in the word list
	Nums  [3]int // 1 to 100
}

func randInt(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

// NewShort makes a fresh short code.
func NewShort() Short {
	loadWords()
	var s Short
	for i := range s.Words {
		s.Words[i] = randInt(len(words))
	}
	for i := range s.Nums {
		s.Nums[i] = 1 + randInt(100)
	}
	return s
}

func (s Short) String() string {
	loadWords()
	var f []string
	for _, w := range s.Words {
		f = append(f, words[w])
	}
	for _, n := range s.Nums {
		f = append(f, strconv.Itoa(n))
	}
	return strings.Join(f, " ")
}

// ParseShort reads a short code however it's written: spaces, dashes or
// dots between, any case, words by their first four letters.
func ParseShort(text string) (Short, error) {
	loadWords()
	var s Short
	f := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') })
	nw, nn := 0, 0
	for _, t := range f {
		if n, err := strconv.Atoi(t); err == nil {
			if n < 1 || n > 100 || nn == len(s.Nums) {
				return s, errors.New("pair: a short code has three numbers, 1 to 100")
			}
			s.Nums[nn], nn = n, nn+1
			continue
		}
		i, ok := wordIndex[t]
		if !ok && len(t) > 4 {
			i, ok = wordIndex[t[:4]]
		}
		if !ok || nw == len(s.Words) {
			return s, errors.New("pair: " + strconv.Quote(t) + " isn't one of the code's words")
		}
		s.Words[nw], nw = i, nw+1
	}
	if nw != len(s.Words) || nn != len(s.Nums) {
		return s, errors.New("pair: a short code is five words and three numbers")
	}
	return s, nil
}

// LooksShort: text is meant as a short code (not a long one).
func LooksShort(text string) bool {
	t := strings.TrimSpace(text)
	return t != "" && !strings.HasPrefix(t, "ratlines-") && strings.ContainsAny(t, " -.")
}

// keys are the lookup name and the key, from the code (slow on purpose).
func (s Short) keys() (id, key []byte) {
	raw := make([]byte, 0, 16)
	for _, w := range s.Words {
		raw = binary.BigEndian.AppendUint16(raw, uint16(w))
	}
	for _, n := range s.Nums {
		raw = append(raw, byte(n))
	}
	out := argon2.IDKey(raw, []byte("ratlines-short-code-v1"), 3, 64*1024, 2, 64)
	return out[:32], out[32:]
}

// ID is what the long code is looked up by.
func (s Short) ID() []byte { id, _ := s.keys(); return id }

// Seal encrypts the long code for whoever has the short one.
func (s Short) Seal(long string) []byte {
	_, key := s.keys()
	return seal(key, []byte(long))
}

// Open decrypts what Seal made.
func (s Short) Open(blob []byte) (string, error) {
	_, key := s.keys()
	plain, err := open(key, blob)
	if err != nil {
		return "", errors.New("pair: that isn't for this code")
	}
	return string(plain), nil
}

func seal(key, plain []byte) []byte {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	return g.Seal(nonce, nonce, plain, nil)
}

func open(key, blob []byte) ([]byte, error) {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	if len(blob) < g.NonceSize() {
		return nil, errors.New("too short")
	}
	return g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], nil)
}

// Check is what two devices pairing nearby both show, in the short
// codes' look: three words and two numbers from both their keys. When
// they match on both screens, nobody sits in between.
func Check(a, b []byte) string {
	loadWords()
	if string(a) > string(b) {
		a, b = b, a
	}
	h := sha256.Sum256(append(append([]byte("ratlines-nearby-check\x00"), a...), b...))
	var f []string
	for i := 0; i < 3; i++ {
		f = append(f, words[int(binary.BigEndian.Uint16(h[2*i:]))%len(words)])
	}
	for i := 0; i < 2; i++ {
		f = append(f, strconv.Itoa(1+int(h[8+i])%100))
	}
	return strings.Join(f, " ")
}
