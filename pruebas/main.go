package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"github.com/example/lluvia"
)

func main() {
	userPub, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("generate user key: %v", err))
	}

	p2p := make([]byte, 64)
	if _, err := rand.Read(p2p); err != nil {
		panic(fmt.Sprintf("read p2p random: %v", err))
	}
	nodePriv := lluvia.DeriveIdentityKey(p2p)
	nodePub := nodePriv.Public().(ed25519.PublicKey)

	toSign, nodeSig, err := lluvia.ComposeAndSign([]byte("test payload"), userPub, nodePriv)
	if err != nil {
		panic(fmt.Sprintf("ComposeAndSign failed: %v", err))
	}

	ok, err := lluvia.Verify(toSign, nodeSig, nodePub)
	if err != nil {
		panic(fmt.Sprintf("Verify failed: %v", err))
	}
	if !ok {
		panic("node signature verification failed")
	}

	// User signs the payload and VerifyUser checks it
	userSig := ed25519.Sign(userPriv, toSign)
	ok, err = lluvia.VerifyUser(toSign, userSig)
	if err != nil {
		panic(fmt.Sprintf("VerifyUser failed: %v", err))
	}
	if !ok {
		panic("user signature verification failed")
	}

	// Freshness check
	if !lluvia.IsTicketFresh(toSign, 30) {
		panic("expected ticket to be fresh")
	}

	// Make an old copy with an earlier timestamp and assert it's not fresh
	old := make([]byte, len(toSign))
	copy(old, toSign)
	ts := binary.BigEndian.Uint64(old[0:8])
	binary.BigEndian.PutUint64(old[0:8], ts-1000)
	if lluvia.IsTicketFresh(old, 30) {
		panic("expected old ticket to be not fresh")
	}

	if len(toSign) != lluvia.PayloadSize {
		panic(fmt.Sprintf("expected payload size %d, got %d", lluvia.PayloadSize, len(toSign)))
	}
	fmt.Println("All tests passed")
}
