package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/example/lluvia"
)

func TestFullFlow(t *testing.T) {
	userPub, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate user key: %v", err)
	}

	p2p := make([]byte, 64)
	if _, err := rand.Read(p2p); err != nil {
		t.Fatalf("read p2p random: %v", err)
	}
	nodePriv := lluvia.DeriveIdentityKey(p2p)
	nodePub := nodePriv.Public().(ed25519.PublicKey)

	toSign, nodeSig, err := lluvia.ComposeAndSign([]byte("test payload"), userPub, nodePriv)
	if err != nil {
		t.Fatalf("ComposeAndSign failed: %v", err)
	}

	ok, err := lluvia.Verify(toSign, nodeSig, nodePub)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !ok {
		t.Fatal("node signature verification failed")
	}

	// User signs the payload and VerifyUser checks it
	userSig := ed25519.Sign(userPriv, toSign)
	ok, err = lluvia.VerifyUser(toSign, userSig)
	if err != nil {
		t.Fatalf("VerifyUser failed: %v", err)
	}
	if !ok {
		t.Fatal("user signature verification failed")
	}

	// Freshness check
	if !lluvia.IsTicketFresh(toSign, 30) {
		t.Fatal("expected ticket to be fresh")
	}

	// Make an old copy with an earlier timestamp and assert it's not fresh
	old := make([]byte, len(toSign))
	copy(old, toSign)
	ts := binary.BigEndian.Uint64(old[0:8])
	binary.BigEndian.PutUint64(old[0:8], ts-1000)
	if lluvia.IsTicketFresh(old, 30) {
		t.Fatal("expected old ticket to be not fresh")
	}

	if len(toSign) != lluvia.PayloadSize {
		t.Fatalf("expected payload size %d, got %d", lluvia.PayloadSize, len(toSign))
	}
}
