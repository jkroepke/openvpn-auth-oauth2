package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func TestPutScratchClearsEncryptedScratch(t *testing.T) {
	t.Parallel()

	cipher, err := New("test-key")
	if err != nil {
		t.Fatal(err)
	}

	scratch := cipher.getScratch()

	for index := range scratch.encrypted {
		scratch.encrypted[index] = 0xff
	}

	cipher.putScratch(scratch)

	for index, value := range scratch.encrypted {
		if value != 0 {
			t.Fatalf("encrypted scratch byte %d was not cleared", index)
		}
	}
}

// timedCiphertext encrypts payload like encryptTimedBytes, but with the given issue time.
func timedCiphertext(t *testing.T, cipher *Cipher, issued time.Time, payload string) string {
	t.Helper()

	var nonce Nonce

	binary.BigEndian.PutUint32(nonce[:], uint32(issued.Unix())) //nolint:gosec // Unix seconds fit until 2106

	return base64.RawURLEncoding.EncodeToString(cipher.timedAEAD.Seal(nonce[:], nonce[:], []byte(payload), nil)) //nolint:gosec // test fixture with a chosen issue time
}

func TestDecryptWithTimeValidatesIssued(t *testing.T) {
	t.Parallel()

	const key = "test-key"

	cipher, err := New(key)
	if err != nil {
		t.Fatal(err)
	}

	longLivedCipher, err := NewWithMaxAge(key, 4*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	expired := timedCiphertext(t, cipher, time.Now().Add(-3*time.Minute), "payload")

	if _, err = cipher.DecryptBytesWithTime([]byte(expired), nil); err == nil || !strings.Contains(err.Error(), "expired after 2m0s") {
		t.Fatalf("expected expiry error, got %v", err)
	}

	decrypted, err := longLivedCipher.DecryptStringWithTime(expired, nil)
	if err != nil || string(decrypted) != "payload" {
		t.Fatalf("expected payload, got %q, %v", decrypted, err)
	}

	future := timedCiphertext(t, cipher, time.Now().Add(time.Minute), "payload")

	if _, err = cipher.DecryptStringWithTime(future, nil); err == nil || !strings.Contains(err.Error(), "issued in future") {
		t.Fatalf("expected future error, got %v", err)
	}
}

func TestMACIsHMACSHA256(t *testing.T) {
	t.Parallel()

	cipher, err := New("test-key")
	if err != nil {
		t.Fatal(err)
	}

	for _, size := range []int{0, 1, 12, 63, 64, 65, 1000} {
		label := strings.Repeat("l", size)
		data := bytes.Repeat([]byte("d"), size)

		expected := hmac.New(sha256.New, cipher.macKey[:])
		expected.Write([]byte(label))
		expected.Write([]byte{0})
		expected.Write(data)

		// Twice, to cover a state taken from the pool.
		for range 2 {
			if sum := cipher.MAC(label, data); !bytes.Equal(sum[:], expected.Sum(nil)) {
				t.Fatalf("size %d: unexpected MAC %x", size, sum)
			}
		}
	}
}
