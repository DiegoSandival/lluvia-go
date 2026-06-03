package handler

import (
	"crypto/ed25519"
	"sync"

	"github.com/DiegoSandival/lluvia"
	protocol "github.com/DiegoSandival/lluvia/protocol"
)

// CentralHandler gestiona todas las operaciones de identidad y criptografía.
// Mantiene en cache claves derivadas y proporciona operaciones criptográficas
// de manera thread-safe.
type CentralHandler struct {
	mu          sync.RWMutex
	derivedKeys map[string]struct {
		privKey ed25519.PrivateKey
		pubKey  ed25519.PublicKey
	}
	parser *protocol.ProtocolParser
}

// NewCentralHandler crea una nueva instancia del handler.
func NewCentralHandler() *CentralHandler {
	return &CentralHandler{
		derivedKeys: make(map[string]struct {
			privKey ed25519.PrivateKey
			pubKey  ed25519.PublicKey
		}),
		parser: protocol.NewProtocolParser(),
	}
}

// GetParser devuelve la instancia del parser de protocolo.
func (h *CentralHandler) GetParser() *protocol.ProtocolParser {
	return h.parser
}

// CacheDerivedKey guarda una clave derivada en el cache.
func (h *CentralHandler) CacheDerivedKey(p2pKeyHash string, privKey ed25519.PrivateKey, pubKey ed25519.PublicKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.derivedKeys[p2pKeyHash] = struct {
		privKey ed25519.PrivateKey
		pubKey  ed25519.PublicKey
	}{privKey, pubKey}
}

// GetCachedDerivedKey recupera una clave derivada del cache.
func (h *CentralHandler) GetCachedDerivedKey(p2pKeyHash string) (ed25519.PrivateKey, ed25519.PublicKey, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if entry, exists := h.derivedKeys[p2pKeyHash]; exists {
		return entry.privKey, entry.pubKey, true
	}
	return nil, nil, false
}

// ClearCache limpia el cache de claves derivadas.
func (h *CentralHandler) ClearCache() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.derivedKeys = make(map[string]struct {
		privKey ed25519.PrivateKey
		pubKey  ed25519.PublicKey
	})
}

// ============================================================================
// COMPOSE_AND_SIGN (0x40)
// Compone un payload de 120 bytes y lo firma con la clave privada del nodo
// ============================================================================

func (h *CentralHandler) ComposeAndSign(parser *protocol.ProtocolParser, msg []byte) []byte {
	// Parsificar el request
	req, err := parser.ComposeAndSignReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeComposeAndSignReqTooShort),
			[]byte("handler.compose_and_sign"),
		)
	}

	// Validar tamaños de clave
	if len(req.UserPubKey) != ed25519.PublicKeySize {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeInvalidKeySize),
			[]byte("user_pub_key must be 32 bytes"),
		)
	}

	if len(req.NodePrivKey) != ed25519.PrivateKeySize {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeInvalidKeySize),
			[]byte("node_priv_key must be 64 bytes"),
		)
	}

	// Ejecutar la operación
	toSign, signature, err := lluvia.ComposeAndSign(
		req.UserData,
		req.UserPubKey,
		ed25519.PrivateKey(req.NodePrivKey),
	)

	if err != nil {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeCryptoOperationFailed),
			[]byte(err.Error()),
		)
	}

	// Componer resultado: [ID: 16][Status: 4][ToSign: 120][Signature: 64]
	result := make([]byte, 16+4+len(toSign)+len(signature))
	copy(result[0:16], req.ID)
	putUint32(result[16:20], 0) // status = 0 (success)
	copy(result[20:20+len(toSign)], toSign)
	copy(result[20+len(toSign):], signature)

	return result
}

// ============================================================================
// VERIFY (0x41)
// Verifica una firma de nodo contra un payload
// ============================================================================

func (h *CentralHandler) Verify(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.VerifyReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeVerifyReqTooShort),
			[]byte("handler.verify"),
		)
	}

	if len(req.NodePubKey) != ed25519.PublicKeySize {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeInvalidKeySize),
			[]byte("node_pub_key must be 32 bytes"),
		)
	}

	// Ejecutar verificación
	valid, err := lluvia.Verify(req.ToSign, req.Signature, req.NodePubKey)

	if err != nil {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeCryptoOperationFailed),
			[]byte(err.Error()),
		)
	}

	// Componer resultado: [ID: 16][Status: 4][Valid: 4]
	result := make([]byte, 24)
	copy(result[0:16], req.ID)
	if valid {
		putUint32(result[16:20], 0) // status = 0 (success)
		putUint32(result[20:24], 1) // valid = 1 (true)
	} else {
		putUint32(result[16:20], 0) // status = 0 (success)
		putUint32(result[20:24], 0) // valid = 0 (false)
	}

	return result
}

// ============================================================================
// DERIVE_KEY (0x42)
// Deriva una clave Ed25519 a partir de una clave P2P
// ============================================================================

func (h *CentralHandler) DeriveKey(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.DeriveKeyReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeDeriveKeyReqTooShort),
			[]byte("handler.derive_key"),
		)
	}

	// Ejecutar derivación
	privKey, pubKey, err := lluvia.DeriveIdentityKey(req.P2PKey)

	if err != nil {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeCryptoOperationFailed),
			[]byte(err.Error()),
		)
	}

	// Componer resultado: [ID: 16][Status: 4][PrivKey: 64][PubKey: 32]
	result := make([]byte, 16+4+len(privKey)+len(pubKey))
	copy(result[0:16], req.ID)
	putUint32(result[16:20], 0) // status = 0 (success)
	copy(result[20:20+len(privKey)], privKey)
	copy(result[20+len(privKey):], pubKey)

	return result
}

// ============================================================================
// VERIFY_USER (0x43)
// Verifica una firma del usuario contra un payload
// ============================================================================

func (h *CentralHandler) VerifyUser(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.VerifyUserReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeVerifyUserReqTooShort),
			[]byte("handler.verify_user"),
		)
	}

	// Ejecutar verificación de usuario
	valid, err := lluvia.VerifyUser(req.ToSign, req.UserSignature)

	if err != nil {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeCryptoOperationFailed),
			[]byte(err.Error()),
		)
	}

	// Componer resultado: [ID: 16][Status: 4][Valid: 4]
	result := make([]byte, 24)
	copy(result[0:16], req.ID)
	if valid {
		putUint32(result[16:20], 0) // status = 0 (success)
		putUint32(result[20:24], 1) // valid = 1 (true)
	} else {
		putUint32(result[16:20], 0) // status = 0 (success)
		putUint32(result[20:24], 0) // valid = 0 (false)
	}

	return result
}

// ============================================================================
// IS_TICKET_FRESH (0x44)
// Verifica si un ticket es reciente (dentro de los N segundos)
// ============================================================================

func (h *CentralHandler) IsTicketFresh(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.IsTicketFreshReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeIsTicketFreshReqTooShort),
			[]byte("handler.is_ticket_fresh"),
		)
	}

	// Ejecutar verificación de frescura
	fresh := lluvia.IsTicketFresh(req.ToSign, int(req.MaxAgeSeconds))

	// Componer resultado: [ID: 16][Status: 4][Fresh: 4]
	result := make([]byte, 24)
	copy(result[0:16], req.ID)
	if fresh {
		putUint32(result[16:20], 0) // status = 0 (success)
		putUint32(result[20:24], 1) // fresh = 1 (true)
	} else {
		putUint32(result[16:20], 0) // status = 0 (success)
		putUint32(result[20:24], 0) // fresh = 0 (false)
	}

	return result
}

// ============================================================================
// CREATE_KEY_PAIR (0x45)
// Crea un nuevo par de claves Ed25519
// ============================================================================

func (h *CentralHandler) CreateKeyPair(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.CreateKeyPairReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeCreateKeyPairReqTooShort),
			[]byte("handler.create_key_pair"),
		)
	}

	// Ejecutar creación de par de claves
	pubKey, privKey, err := lluvia.CreateKeyPairs()

	if err != nil {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeKeyGenerationFailed),
			[]byte(err.Error()),
		)
	}

	// Componer resultado: [ID: 16][Status: 4][PubKey: 32][PrivKey: 64]
	result := make([]byte, 16+4+len(pubKey)+len(privKey))
	copy(result[0:16], req.ID)
	putUint32(result[16:20], 0) // status = 0 (success)
	copy(result[20:20+len(pubKey)], pubKey)
	copy(result[20+len(pubKey):], privKey)

	return result
}

// ============================================================================
// SIGN_PAYLOAD (0x46)
// Firma un payload con una clave privada
// ============================================================================

func (h *CentralHandler) SignPayload(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.SignPayloadReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeSignPayloadReqTooShort),
			[]byte("handler.sign_payload"),
		)
	}

	if len(req.PrivKey) != ed25519.PrivateKeySize {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeInvalidKeySize),
			[]byte("priv_key must be 64 bytes"),
		)
	}

	// Ejecutar firma
	signature := lluvia.Sign(req.ToSign, ed25519.PrivateKey(req.PrivKey))

	// Componer resultado: [ID: 16][Status: 4][Signature: 64]
	result := make([]byte, 16+4+len(signature))
	copy(result[0:16], req.ID)
	putUint32(result[16:20], 0) // status = 0 (success)
	copy(result[20:], signature)

	return result
}

// ============================================================================
// GET_PUBLIC_KEY (0x48)
// Obtiene la clave pública derivada de una clave P2P
// ============================================================================

func (h *CentralHandler) GetPublicKey(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.GetPublicKeyReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeGetPublicKeyReqTooShort),
			[]byte("handler.get_public_key"),
		)
	}

	// Ejecutar derivación de clave pública
	_, pubKey, err := lluvia.DeriveIdentityKey(req.P2PKey)

	if err != nil {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeCryptoOperationFailed),
			[]byte(err.Error()),
		)
	}

	// Componer resultado: [ID: 16][Status: 4][PubKey: 32]
	result := make([]byte, 16+4+len(pubKey))
	copy(result[0:16], req.ID)
	putUint32(result[16:20], 0) // status = 0 (success)
	copy(result[20:], pubKey)

	return result
}

// ============================================================================
// VALIDATE_TICKET (0x47)
// Validación completa de un ticket (nodo + usuario + frescura)
// ============================================================================

func (h *CentralHandler) ValidateTicket(parser *protocol.ProtocolParser, msg []byte) []byte {
	req, err := parser.ValidateTicketReq(msg)
	if err != nil {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeValidateTicketReqTooShort),
			[]byte("handler.validate_ticket"),
		)
	}

	if len(req.NodePubKey) != ed25519.PublicKeySize {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeInvalidKeySize),
			[]byte("node_pub_key must be 32 bytes"),
		)
	}

	// 1. Verificar firma del nodo
	nodeValid, err := lluvia.Verify(req.ToSign, req.Signature, req.NodePubKey)
	if err != nil || !nodeValid {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeInvalidSignature),
			[]byte("node signature verification failed"),
		)
	}

	// 2. Verificar firma del usuario
	userValid, err := lluvia.VerifyUser(req.ToSign, req.UserSignature)
	if err != nil || !userValid {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeInvalidSignature),
			[]byte("user signature verification failed"),
		)
	}

	// 3. Verificar frescura del ticket
	if !lluvia.IsTicketFresh(req.ToSign, int(req.MaxAgeSeconds)) {
		return parser.ErrorResultBytes(
			req.ID,
			uint32(protocol.ErrorCodeTicketExpired),
			[]byte("ticket has expired"),
		)
	}

	// Componer resultado: [ID: 16][Status: 4][Valid: 4]
	result := make([]byte, 24)
	copy(result[0:16], req.ID)
	putUint32(result[16:20], 0) // status = 0 (success)
	putUint32(result[20:24], 1) // valid = 1 (all checks passed)

	return result
}

// ============================================================================
// Utilidades
// ============================================================================

func putUint32(b []byte, v uint32) {
	_ = b[3]
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}
