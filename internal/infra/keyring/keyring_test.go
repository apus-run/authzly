package keyring

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKeyring_IssueVerifyAndRotate(t *testing.T) {
	t.Parallel()

	k1, err := GenerateKey()
	require.NoError(t, err)
	k2, err := GenerateKey()
	require.NoError(t, err)

	ring1, err := New(Config{
		ActiveKeyID: "k1",
		Keys:        map[string]string{"k1": k1},
	})
	require.NoError(t, err)

	issued, err := ring1.NewAPIKey()
	require.NoError(t, err)
	require.Equal(t, "k1", issued.HMACKeyID)
	require.NotEmpty(t, issued.KeyID)
	require.NotEmpty(t, issued.SecretHash)

	keyID, secret, err := ParseAPIKey(issued.Raw)
	require.NoError(t, err)
	require.Equal(t, issued.KeyID, keyID)
	require.True(t, ring1.VerifyAPIKey(issued.HMACKeyID, keyID, secret, issued.SecretHash))
	require.False(t, ring1.VerifyAPIKey(issued.HMACKeyID, keyID, secret+"x", issued.SecretHash))

	// Rotate active key to k2 while retaining k1.
	ring2, err := New(Config{
		ActiveKeyID: "k2",
		Keys:        map[string]string{"k1": k1, "k2": k2},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"k1", "k2"}, ring2.KeyIDs())

	// Old key still verifies under k1.
	require.True(t, ring2.VerifyAPIKey(issued.HMACKeyID, keyID, secret, issued.SecretHash))
	// Wrong hmac key id fails closed.
	require.False(t, ring2.VerifyAPIKey("k2", keyID, secret, issued.SecretHash))

	// New key issues under k2.
	issued2, err := ring2.NewAPIKey()
	require.NoError(t, err)
	require.Equal(t, "k2", issued2.HMACKeyID)
	id2, sec2, err := ParseAPIKey(issued2.Raw)
	require.NoError(t, err)
	require.True(t, ring2.VerifyAPIKey(issued2.HMACKeyID, id2, sec2, issued2.SecretHash))
}

func TestKeyring_ValidationErrors(t *testing.T) {
	t.Parallel()

	_, err := New(Config{})
	require.Error(t, err)

	_, err = New(Config{ActiveKeyID: "k1", Keys: map[string]string{"k1": "not-base64!!!"}})
	require.Error(t, err)

	_, err = New(Config{ActiveKeyID: "k1", Keys: map[string]string{"k1": "c2hvcnQ="}})
	require.ErrorContains(t, err, "too short")

	validKey, err := GenerateKey()
	require.NoError(t, err)
	_, err = New(Config{ActiveKeyID: "k2", Keys: map[string]string{"k1": validKey}})
	require.ErrorContains(t, err, "not present")
}
