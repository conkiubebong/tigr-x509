//go:build ignore

// Builds tests/corpus/mutants.hex: malformed variants of the valid corpora
// (bit flips, byte changes, deletions, insertions, truncations, trailing
// bytes). Deterministic. Run: go run tests/golden/gen_mutants.go tests/corpus
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	dir := os.Args[1]
	r := rand.New(rand.NewSource(2024))
	var out strings.Builder
	for _, src := range []string{"go_certs", "rust_certs", "openssl_certs", "tigr_certs"} {
		f, err := os.Open(filepath.Join(dir, src+".hex"))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		n := 0
		for sc.Scan() {
			parts := strings.SplitN(sc.Text(), "\t", 2)
			if len(parts) != 2 {
				continue
			}
			der, _ := hex.DecodeString(parts[1])
			n++
			// every source certificate yields 12 mutants; the first few are structure-aware
			for m := 0; m < 12; m++ {
				b := append([]byte{}, der...)
				switch m {
				case 0:
					b = b[:len(b)-1]
				case 1:
					b = append(b, 0)
				case 2:
					b = b[:r.Intn(len(b))]
				case 3:
					// corrupt the outer length
					b[1] ^= byte(1 << uint(r.Intn(8)))
				case 4:
					// flip a bit in the signature (last 20 bytes)
					b[len(b)-1-r.Intn(20)] ^= 1 << uint(r.Intn(8))
				default:
					for k := 0; k < 1+r.Intn(3); k++ {
						p := r.Intn(len(b))
						switch r.Intn(4) {
						case 0:
							b[p] = byte(r.Intn(256))
						case 1:
							b[p] ^= 1 << uint(r.Intn(8))
						case 2:
							b = append(b[:p], b[p+1:]...)
						case 3:
							b = append(b[:p], append([]byte{byte(r.Intn(256))}, b[p:]...)...)
						}
					}
				}
				out.WriteString(fmt.Sprintf("mut_%s_%d_%d\t%s\n", src, n, m, hex.EncodeToString(b)))
			}
		}
		f.Close()
	}
	os.WriteFile(filepath.Join(dir, "mutants.hex"), []byte(out.String()), 0o644)
}
