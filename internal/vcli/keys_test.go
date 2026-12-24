package vcli

import (
	"bytes"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// vtestKey is the made-up public key of a seed: 32 equal bytes.
func vtestKey(seed byte) [33]byte {
	var k [33]byte
	copy(k[:], vtestKeySlice(seed))
	return k
}

func vtestKeySlice(seed byte) []byte {
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{seed}, 32))
	return k.PubKey().Compressed()
}
