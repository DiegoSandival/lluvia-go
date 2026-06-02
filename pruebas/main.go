package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"github.com/DiegoSandival/lluvia"
	handler "github.com/DiegoSandival/lluvia/handler"
	protocol "github.com/DiegoSandival/lluvia/protocol"
)

func main() {
	fmt.Println("=== Lluvia Identity Protocol Tests ===\n")

	// Test 1: Basic cryptographic operations
	fmt.Println("Test 1: Basic cryptographic operations")
	testBasicCrypto()

	// Test 2: Handler operations
	fmt.Println("\nTest 2: Handler protocol operations")
	testHandlerOperations()

	// Test 3: Protocol message parsing
	fmt.Println("\nTest 3: Protocol message parsing")
	testProtocolMessages()

	fmt.Println("\n✅ All tests passed!")
}

// testBasicCrypto prueba las operaciones criptográficas básicas
func testBasicCrypto() {
	userPub, userPriv, err := lluvia.CreateKeyPairs()
	if err != nil {
		panic(fmt.Sprintf("create key pairs: %v", err))
	}

	p2p := make([]byte, 64)
	if _, err := rand.Read(p2p); err != nil {
		panic(fmt.Sprintf("read p2p random: %v", err))
	}

	nodePriv, nodePub, err := lluvia.DeriveIdentityKey(p2p)
	if err != nil {
		panic(fmt.Sprintf("derive identity key: %v", err))
	}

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
	userSig := lluvia.Sign(toSign, userPriv)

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

	fmt.Println("  ✓ Key creation")
	fmt.Println("  ✓ Identity key derivation")
	fmt.Println("  ✓ Payload composition and signing")
	fmt.Println("  ✓ Node signature verification")
	fmt.Println("  ✓ User signature verification")
	fmt.Println("  ✓ Ticket freshness check")
}

// testHandlerOperations prueba las operaciones del handler
func testHandlerOperations() {
	h := handler.NewCentralHandler()
	parser := protocol.NewProtocolParser()

	// Test CREATE_KEY_PAIR
	createKeyMsg := buildCreateKeyPairMsg()
	response := h.CreateKeyPair(parser, createKeyMsg)
	if len(response) < 20 {
		panic("invalid CreateKeyPair response")
	}
	fmt.Println("  ✓ CREATE_KEY_PAIR (0x45)")

	// Test DERIVE_KEY
	p2pKey := make([]byte, 64)
	rand.Read(p2pKey)
	deriveMsg := buildDeriveKeyMsg(p2pKey)
	response = h.DeriveKey(parser, deriveMsg)
	if len(response) < 20 {
		panic("invalid DeriveKey response")
	}
	fmt.Println("  ✓ DERIVE_KEY (0x42)")

	// Test GET_PUBLIC_KEY
	getPubMsg := buildGetPublicKeyMsg(p2pKey)
	response = h.GetPublicKey(parser, getPubMsg)
	if len(response) < 20 {
		panic("invalid GetPublicKey response")
	}
	fmt.Println("  ✓ GET_PUBLIC_KEY (0x48)")

	// Test full workflow
	userPub, userPriv, _ := lluvia.CreateKeyPairs()
	nodePriv, nodePub, _ := lluvia.DeriveIdentityKey(p2pKey)

	toSign, nodeSig, _ := lluvia.ComposeAndSign([]byte("test"), userPub, nodePriv)
	userSig := lluvia.Sign(toSign, userPriv)

	// Test VERIFY
	verifyMsg := buildVerifyMsg(toSign, nodeSig, nodePub)
	response = h.Verify(parser, verifyMsg)
	if len(response) < 24 {
		panic("invalid Verify response")
	}
	fmt.Println("  ✓ VERIFY (0x41)")

	// Test VERIFY_USER
	verifyUserMsg := buildVerifyUserMsg(toSign, userSig)
	response = h.VerifyUser(parser, verifyUserMsg)
	if len(response) < 24 {
		panic("invalid VerifyUser response")
	}
	fmt.Println("  ✓ VERIFY_USER (0x43)")

	// Test IS_TICKET_FRESH
	freshMsg := buildIsTicketFreshMsg(toSign, 30)
	response = h.IsTicketFresh(parser, freshMsg)
	if len(response) < 24 {
		panic("invalid IsTicketFresh response")
	}
	fmt.Println("  ✓ IS_TICKET_FRESH (0x44)")

	// Test VALIDATE_TICKET (full validation)
	validateMsg := buildValidateTicketMsg(toSign, nodeSig, nodePub, userSig, 30)
	response = h.ValidateTicket(parser, validateMsg)
	if len(response) < 24 {
		panic("invalid ValidateTicket response")
	}
	fmt.Println("  ✓ VALIDATE_TICKET (0x47)")

	// Test COMPOSE_AND_SIGN
	composeMsg := buildComposeAndSignMsg([]byte("test"), userPub, nodePriv)
	response = h.ComposeAndSign(parser, composeMsg)
	if len(response) < 20 {
		panic("invalid ComposeAndSign response")
	}
	fmt.Println("  ✓ COMPOSE_AND_SIGN (0x40)")

	// Test SIGN_PAYLOAD
	signMsg := buildSignPayloadMsg(toSign, userPriv)
	response = h.SignPayload(parser, signMsg)
	if len(response) < 20 {
		panic("invalid SignPayload response")
	}
	fmt.Println("  ✓ SIGN_PAYLOAD (0x46)")
}

// testProtocolMessages prueba el parsing de mensajes de protocolo
func testProtocolMessages() {
	parser := protocol.NewProtocolParser()

	// Test extraction de opcode
	msg := make([]byte, 4)
	msg[3] = protocol.OpcodeComposeAndSign
	if parser.Opcode(msg) != protocol.OpcodeComposeAndSign {
		panic("opcode extraction failed")
	}
	fmt.Println("  ✓ Opcode extraction")

	// Test extraction de request ID
	msg = make([]byte, 20)
	for i := 0; i < 16; i++ {
		msg[4+i] = byte(i)
	}
	id := parser.RequestID(msg)
	if len(id) != 16 {
		panic("request ID extraction failed")
	}
	fmt.Println("  ✓ Request ID extraction")

	// Test error result generation
	errorMsg := parser.ErrorResultBytes(id, uint32(protocol.ErrorCodeUnknownOpcode), []byte("test error"))
	if len(errorMsg) < 20 {
		panic("error result generation failed")
	}
	fmt.Println("  ✓ Error result generation")
}

// ============================================================================
// Funciones auxiliares para construir mensajes
// ============================================================================

func buildCreateKeyPairMsg() []byte {
	msg := make([]byte, 20)
	msg[3] = protocol.OpcodeCreateKeyPair
	rand.Read(msg[4:20])
	return msg
}

func buildDeriveKeyMsg(p2pKey []byte) []byte {
	msg := make([]byte, 24+len(p2pKey))
	msg[3] = protocol.OpcodeDeriveKey
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(p2pKey)))
	copy(msg[24:], p2pKey)
	return msg
}

func buildGetPublicKeyMsg(p2pKey []byte) []byte {
	msg := make([]byte, 24+len(p2pKey))
	msg[3] = protocol.OpcodeGetPublicKey
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(p2pKey)))
	copy(msg[24:], p2pKey)
	return msg
}

func buildVerifyMsg(toSign, sig, pubKey []byte) []byte {
	msg := make([]byte, 32+len(toSign)+len(sig)+len(pubKey))
	msg[3] = protocol.OpcodeVerify
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(toSign)))
	binary.BigEndian.PutUint32(msg[24:28], uint32(len(sig)))
	binary.BigEndian.PutUint32(msg[28:32], uint32(len(pubKey)))
	copy(msg[32:], toSign)
	copy(msg[32+len(toSign):], sig)
	copy(msg[32+len(toSign)+len(sig):], pubKey)
	return msg
}

func buildVerifyUserMsg(toSign, userSig []byte) []byte {
	msg := make([]byte, 28+len(toSign)+len(userSig))
	msg[3] = protocol.OpcodeVerifyUser
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(toSign)))
	binary.BigEndian.PutUint32(msg[24:28], uint32(len(userSig)))
	copy(msg[28:], toSign)
	copy(msg[28+len(toSign):], userSig)
	return msg
}

func buildIsTicketFreshMsg(toSign []byte, maxAge int) []byte {
	msg := make([]byte, 28+len(toSign))
	msg[3] = protocol.OpcodeIsTicketFresh
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(toSign)))
	binary.BigEndian.PutUint32(msg[24:28], uint32(maxAge))
	copy(msg[28:], toSign)
	return msg
}

func buildValidateTicketMsg(toSign, sig, pubKey, userSig []byte, maxAge int) []byte {
	msg := make([]byte, 36+len(toSign)+len(sig)+len(pubKey)+len(userSig))
	msg[3] = protocol.OpcodeValidateTicket
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(toSign)))
	binary.BigEndian.PutUint32(msg[24:28], uint32(len(sig)))
	binary.BigEndian.PutUint32(msg[28:32], uint32(len(pubKey)))
	binary.BigEndian.PutUint32(msg[32:36], uint32(len(userSig)))
	binary.BigEndian.PutUint32(msg[36:40], uint32(maxAge))
	copy(msg[40:], toSign)
	copy(msg[40+len(toSign):], sig)
	copy(msg[40+len(toSign)+len(sig):], pubKey)
	copy(msg[40+len(toSign)+len(sig)+len(pubKey):], userSig)
	return msg
}

func buildComposeAndSignMsg(userData, userPub, nodePriv []byte) []byte {
	msg := make([]byte, 32+len(userData)+len(userPub)+len(nodePriv))
	msg[3] = protocol.OpcodeComposeAndSign
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(userData)))
	binary.BigEndian.PutUint32(msg[24:28], uint32(len(userPub)))
	binary.BigEndian.PutUint32(msg[28:32], uint32(len(nodePriv)))
	copy(msg[32:], userData)
	copy(msg[32+len(userData):], userPub)
	copy(msg[32+len(userData)+len(userPub):], nodePriv)
	return msg
}

func buildSignPayloadMsg(toSign, privKey []byte) []byte {
	msg := make([]byte, 28+len(toSign)+len(privKey))
	msg[3] = protocol.OpcodeSignPayload
	rand.Read(msg[4:20])
	binary.BigEndian.PutUint32(msg[20:24], uint32(len(toSign)))
	binary.BigEndian.PutUint32(msg[24:28], uint32(len(privKey)))
	copy(msg[28:], toSign)
	copy(msg[28+len(toSign):], privKey)
	return msg
}
