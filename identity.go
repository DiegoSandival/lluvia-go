package lluvia

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"

	"golang.org/x/crypto/blake2b"
)

// PayloadSize es el tamaño exacto del mensaje a firmar (120 bytes).
const PayloadSize = 120

// ComposeAndSign construye el payload de 120 bytes (timestamp, node_id aleatorio,
// clave pública del nodo, clave pública del usuario y hash Blake2b-256 de los datos)
// y lo firma con nodePrivKey.
// Devuelve el payload, la firma y un error si algo falla.
func ComposeAndSign(userData []byte, userPubKey ed25519.PublicKey, nodePrivKey ed25519.PrivateKey) (toSign []byte, signature []byte, err error) {
	if len(userPubKey) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid user public key size")
	}
	if len(nodePrivKey) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("invalid node private key size")
	}

	// 1. timestamp (8 bytes, big-endian)
	ts := time.Now().Unix()

	// 2. node_id (16 bytes aleatorios)
	nodeID := make([]byte, 16)
	if _, err := rand.Read(nodeID); err != nil {
		return nil, nil, err
	}

	// 3. node_pub_key (32 bytes)
	nodePubKey := nodePrivKey.Public().(ed25519.PublicKey)

	// 4. user_pub_key (32 bytes) – validada arriba

	// 5. user_data_hash (32 bytes) – Blake2b-256
	userHash := blake2b.Sum256(userData)

	// Montamos el buffer de 120 bytes
	buf := make([]byte, PayloadSize)
	binary.BigEndian.PutUint64(buf[0:8], uint64(ts))
	copy(buf[8:24], nodeID)
	copy(buf[24:56], nodePubKey)
	copy(buf[56:88], userPubKey)
	copy(buf[88:120], userHash[:]) // userHash es [32]byte, pasamos la rebanada

	// Firmamos el buffer completo
	sig := ed25519.Sign(nodePrivKey, buf)
	return buf, sig, nil
}

// Verify comprueba que toSign tenga exactamente PayloadSize bytes
// y que la firma sea válida con nodePubKey.
func Verify(toSign []byte, signature []byte, nodePubKey ed25519.PublicKey) (bool, error) {
	if len(toSign) != PayloadSize {
		return false, errors.New("toSign must be exactly 120 bytes")
	}
	if len(nodePubKey) != ed25519.PublicKeySize {
		return false, errors.New("invalid node public key size")
	}
	return ed25519.Verify(nodePubKey, toSign, signature), nil
}

// DeriveIdentityKey lee los bytes crudos del client.key de tu P2P
// y deriva una clave Ed25519 exclusiva para la capa de identidad.
func DeriveIdentityKey(p2pKeyBytes []byte) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	// 1. Usamos Blake2b para triturar la llave P2P original
	// Le añadimos un "Domain Separator" (un texto único) al final.
	// Si alguna vez necesitas derivar OTRA llave para otra cosa, solo cambias este texto.
	seedMaterial := append(p2pKeyBytes, []byte("samsara_identity_node_key_v1")...)

	// 2. Sum256 nos da exactamente 32 bytes de salida garantizados
	seedHash := blake2b.Sum256(seedMaterial)

	// 3. Generamos el par de llaves Ed25519 a partir de esta nueva semilla
	// NewKeyFromSeed(seed) genera la clave privada de 64 bytes
	// (los primeros 32 son el seed, los últimos 32 son la publica).
	nodePriv := ed25519.NewKeyFromSeed(seedHash[:])
	nodePub := nodePriv.Public().(ed25519.PublicKey)

	return nodePriv, nodePub, nil
}

// VerifyUser comprueba que el usuario realmente firmó el payload.
// Extrae mágicamente la llave pública del usuario desde dentro de los 120 bytes,
// garantizando que se está validando contra la identidad original.
func VerifyUser(toSign []byte, userSignature []byte) (bool, error) {
	if len(toSign) != PayloadSize {
		return false, errors.New("invalid toSign size")
	}

	// Como serializamos los bytes de forma estricta, sabemos exactamente
	// dónde está la llave pública del usuario (bytes 56 al 88)
	userPubKey := toSign[56:88]

	// Verificamos matemáticamente la firma del usuario
	return ed25519.Verify(userPubKey, toSign, userSignature), nil
}

// IsTicketFresh revisa el timestamp incrustado en el payload para asegurar
// que el ticket no sea viejo o robado (ej. máximo 30 segundos de antigüedad).
func IsTicketFresh(toSign []byte, maxAgeSeconds int) bool {
	if len(toSign) != PayloadSize {
		return false
	}

	// Extraemos los primeros 8 bytes que corresponden al timestamp
	tsUint := binary.BigEndian.Uint64(toSign[0:8])
	ticketTime := int64(tsUint)
	currentTime := time.Now().Unix()
	maxAge := int64(maxAgeSeconds)

	// Si el ticket viene del futuro (des-sincronización de reloj) o es más viejo que maxAgeSeconds
	if currentTime < ticketTime-5 || currentTime-ticketTime > maxAge {
		return false
	}

	return true
}

func CreateKeyPairs() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	userPub, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, errors.New("generate user key: " + err.Error())
	}
	return userPub, userPriv, nil
}

func Sign(toSign []byte, userPriv ed25519.PrivateKey) []byte {
	return ed25519.Sign(userPriv, toSign)
}
