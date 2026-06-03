package protocol

import (
	"encoding/binary"
)

// ProtocolParser maneja la parsificación de mensajes del protocolo lluvia.
type ProtocolParser struct{}

// NewProtocolParser crea una nueva instancia del parser.
func NewProtocolParser() *ProtocolParser {
	return &ProtocolParser{}
}

// Opcode extrae el opcode del mensaje (último byte de los primeros 4 bytes).
// Formato: [Opcode: 4] donde el opcode es el byte 3 (índice 3).
func (p *ProtocolParser) Opcode(msg []byte) byte {
	if len(msg) < 4 {
		return 0
	}
	return msg[3]
}

// RequestID extrae el ID del request (16 bytes después del opcode).
// Formato: [Opcode: 4][ID: 16]...
func (p *ProtocolParser) RequestID(msg []byte) []byte {
	if len(msg) < 20 {
		return make([]byte, 16)
	}
	id := make([]byte, 16)
	copy(id, msg[4:20])
	return id
}

// ============================================================================
// Mensaje: COMPOSE_AND_SIGN (0x40)
// Estructura:
// [Opcode: 4][ID: 16][UserDataLen: 4][UserPubKeyLen: 4][NodePrivKeyLen: 4]
// [UserData: N][UserPubKey: 32][NodePrivKey: 64]
// ============================================================================

type ComposeAndSignReqMessage struct {
	ID          []byte
	UserData    []byte
	UserPubKey  []byte
	NodePrivKey []byte
}

func (p *ProtocolParser) ComposeAndSignReq(msg []byte) (ComposeAndSignReqMessage, error) {
	var m ComposeAndSignReqMessage

	// Cabecera: opcode(4) + id(16) + userDataLen(4) + userPubKeyLen(4) + nodePrivKeyLen(4) = 32 bytes
	if len(msg) < 32 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	userDataLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	userPubKeyLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	nodePrivKeyLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	totalVarLen := int(userDataLen + userPubKeyLen + nodePrivKeyLen)
	if len(msg) < offset+totalVarLen {
		return m, ErrMessageIncomplete
	}

	m.UserData = make([]byte, userDataLen)
	copy(m.UserData, msg[offset:offset+int(userDataLen)])
	offset += int(userDataLen)

	m.UserPubKey = make([]byte, userPubKeyLen)
	copy(m.UserPubKey, msg[offset:offset+int(userPubKeyLen)])
	offset += int(userPubKeyLen)

	m.NodePrivKey = make([]byte, nodePrivKeyLen)
	copy(m.NodePrivKey, msg[offset:offset+int(nodePrivKeyLen)])

	return m, nil
}

// ============================================================================
// Mensaje: VERIFY (0x41)
// Estructura:
// [Opcode: 4][ID: 16][ToSignLen: 4][SignatureLen: 4][NodePubKeyLen: 4]
// [ToSign: 120][Signature: 64][NodePubKey: 32]
// ============================================================================

type VerifyReqMessage struct {
	ID         []byte
	ToSign     []byte
	Signature  []byte
	NodePubKey []byte
}

func (p *ProtocolParser) VerifyReq(msg []byte) (VerifyReqMessage, error) {
	var m VerifyReqMessage

	if len(msg) < 32 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	toSignLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	sigLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	pubKeyLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	totalVarLen := int(toSignLen + sigLen + pubKeyLen)
	if len(msg) < offset+totalVarLen {
		return m, ErrMessageIncomplete
	}

	m.ToSign = make([]byte, toSignLen)
	copy(m.ToSign, msg[offset:offset+int(toSignLen)])
	offset += int(toSignLen)

	m.Signature = make([]byte, sigLen)
	copy(m.Signature, msg[offset:offset+int(sigLen)])
	offset += int(sigLen)

	m.NodePubKey = make([]byte, pubKeyLen)
	copy(m.NodePubKey, msg[offset:offset+int(pubKeyLen)])

	return m, nil
}

// ============================================================================
// Mensaje: DERIVE_KEY (0x42)
// Estructura:
// [Opcode: 4][ID: 16][P2PKeyLen: 4]
// [P2PKey: 64]
// ============================================================================

type DeriveKeyReqMessage struct {
	ID     []byte
	P2PKey []byte
}

func (p *ProtocolParser) DeriveKeyReq(msg []byte) (DeriveKeyReqMessage, error) {
	var m DeriveKeyReqMessage

	if len(msg) < 24 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	p2pKeyLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	if len(msg) < offset+int(p2pKeyLen) {
		return m, ErrMessageIncomplete
	}

	m.P2PKey = make([]byte, p2pKeyLen)
	copy(m.P2PKey, msg[offset:offset+int(p2pKeyLen)])

	return m, nil
}

// ============================================================================
// Mensaje: VERIFY_USER (0x43)
// Estructura:
// [Opcode: 4][ID: 16][ToSignLen: 4][UserSignatureLen: 4]
// [ToSign: 120][UserSignature: 64]
// ============================================================================

type VerifyUserReqMessage struct {
	ID            []byte
	ToSign        []byte
	UserSignature []byte
}

func (p *ProtocolParser) VerifyUserReq(msg []byte) (VerifyUserReqMessage, error) {
	var m VerifyUserReqMessage

	if len(msg) < 28 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	toSignLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	userSigLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	totalVarLen := int(toSignLen + userSigLen)
	if len(msg) < offset+totalVarLen {
		return m, ErrMessageIncomplete
	}

	m.ToSign = make([]byte, toSignLen)
	copy(m.ToSign, msg[offset:offset+int(toSignLen)])
	offset += int(toSignLen)

	m.UserSignature = make([]byte, userSigLen)
	copy(m.UserSignature, msg[offset:offset+int(userSigLen)])

	return m, nil
}

// ============================================================================
// Mensaje: IS_TICKET_FRESH (0x44)
// Estructura:
// [Opcode: 4][ID: 16][ToSignLen: 4][MaxAgeSeconds: 4]
// [ToSign: 120]
// ============================================================================

type IsTicketFreshReqMessage struct {
	ID            []byte
	ToSign        []byte
	MaxAgeSeconds uint32
}

func (p *ProtocolParser) IsTicketFreshReq(msg []byte) (IsTicketFreshReqMessage, error) {
	var m IsTicketFreshReqMessage

	if len(msg) < 28 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	toSignLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	m.MaxAgeSeconds = binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	if len(msg) < offset+int(toSignLen) {
		return m, ErrMessageIncomplete
	}

	m.ToSign = make([]byte, toSignLen)
	copy(m.ToSign, msg[offset:offset+int(toSignLen)])

	return m, nil
}

// ============================================================================
// Mensaje: SIGN_PAYLOAD (0x46)
// Estructura:
// [Opcode: 4][ID: 16][ToSignLen: 4][PrivKeyLen: 4]
// [ToSign: N][PrivKey: 64]
// ============================================================================

type SignPayloadReqMessage struct {
	ID      []byte
	ToSign  []byte
	PrivKey []byte
}

func (p *ProtocolParser) SignPayloadReq(msg []byte) (SignPayloadReqMessage, error) {
	var m SignPayloadReqMessage

	if len(msg) < 28 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	toSignLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	privKeyLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	totalVarLen := int(toSignLen + privKeyLen)
	if len(msg) < offset+totalVarLen {
		return m, ErrMessageIncomplete
	}

	m.ToSign = make([]byte, toSignLen)
	copy(m.ToSign, msg[offset:offset+int(toSignLen)])
	offset += int(toSignLen)

	m.PrivKey = make([]byte, privKeyLen)
	copy(m.PrivKey, msg[offset:offset+int(privKeyLen)])

	return m, nil
}

// ============================================================================
// Mensaje: VALIDATE_TICKET (0x47)
// Estructura:
// [Opcode: 4][ID: 16][ToSignLen: 4][SignatureLen: 4][NodePubKeyLen: 4][UserSignatureLen: 4][MaxAgeSeconds: 4]
// [ToSign: 120][Signature: 64][NodePubKey: 32][UserSignature: 64]
// ============================================================================

type ValidateTicketReqMessage struct {
	ID            []byte
	ToSign        []byte
	Signature     []byte
	NodePubKey    []byte
	UserSignature []byte
	MaxAgeSeconds uint32
}

func (p *ProtocolParser) ValidateTicketReq(msg []byte) (ValidateTicketReqMessage, error) {
	var m ValidateTicketReqMessage

	if len(msg) < 36 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	toSignLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	sigLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	pubKeyLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	userSigLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	m.MaxAgeSeconds = binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	totalVarLen := int(toSignLen + sigLen + pubKeyLen + userSigLen)
	if len(msg) < offset+totalVarLen {
		return m, ErrMessageIncomplete
	}

	m.ToSign = make([]byte, toSignLen)
	copy(m.ToSign, msg[offset:offset+int(toSignLen)])
	offset += int(toSignLen)

	m.Signature = make([]byte, sigLen)
	copy(m.Signature, msg[offset:offset+int(sigLen)])
	offset += int(sigLen)

	m.NodePubKey = make([]byte, pubKeyLen)
	copy(m.NodePubKey, msg[offset:offset+int(pubKeyLen)])
	offset += int(pubKeyLen)

	m.UserSignature = make([]byte, userSigLen)
	copy(m.UserSignature, msg[offset:offset+int(userSigLen)])

	return m, nil
}

// ============================================================================
// Mensaje: GET_PUBLIC_KEY (0x48)
// Estructura:
// [Opcode: 4][ID: 16][P2PKeyLen: 4]
// [P2PKey: 64]
// ============================================================================

type GetPublicKeyReqMessage struct {
	ID     []byte
	P2PKey []byte
}

func (p *ProtocolParser) GetPublicKeyReq(msg []byte) (GetPublicKeyReqMessage, error) {
	var m GetPublicKeyReqMessage

	if len(msg) < 24 {
		return m, ErrMessageTooShort
	}

	offset := 0
	offset += 4 // opcode

	m.ID = make([]byte, 16)
	copy(m.ID, msg[offset:offset+16])
	offset += 16

	p2pKeyLen := binary.BigEndian.Uint32(msg[offset : offset+4])
	offset += 4

	if len(msg) < offset+int(p2pKeyLen) {
		return m, ErrMessageIncomplete
	}

	m.P2PKey = make([]byte, p2pKeyLen)
	copy(m.P2PKey, msg[offset:offset+int(p2pKeyLen)])

	return m, nil
}

// ============================================================================
// Mensaje: CREATE_KEY_PAIR (0x45)
// Estructura:
// [Opcode: 4][ID: 16]
// (sin payload adicional)
// ============================================================================

type CreateKeyPairReqMessage struct {
	ID []byte
}

func (p *ProtocolParser) CreateKeyPairReq(msg []byte) (CreateKeyPairReqMessage, error) {
	var m CreateKeyPairReqMessage

	if len(msg) < 20 {
		return m, ErrMessageTooShort
	}

	m.ID = make([]byte, 16)
	copy(m.ID, msg[4:20])

	return m, nil
}
