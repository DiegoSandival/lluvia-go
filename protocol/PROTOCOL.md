# Lluvia Protocol Documentation

Lluvia es un protocolo de criptografía e identidad basado en Ed25519. Proporciona operaciones criptográficas para composición de identidades, verificación de tickets, y derivación de claves.

## Protocolo General

Todos los mensajes siguen este formato base:
```
[Opcode: 4 bytes (big-endian)]
[Request ID: 16 bytes (random)]
[Variable Headers: según opcode]
[Variable Payload: según opcode]
```

## Respuestas de Error

Cuando ocurre un error en cualquier operación:
```
[Request ID: 16 bytes]
[Error Code: 4 bytes (big-endian)]
[Error Info: variable (ASCII text)]
```

## Opcodes

Los opcodes de lluvia utilizan el rango `0x40-0x48` para evitar colisiones:
- synap2p-go: `0x01-0x10`
- samsara-go: `0x20-0x28`
- lluvia-go: `0x40-0x48`

### 0x40: COMPOSE_AND_SIGN

Compone un payload de identidad de 120 bytes y lo firma con la clave privada del nodo.

**Request:**
```
[Opcode: 4]
[ID: 16]
[UserDataLen: 4]
[UserPubKeyLen: 4]
[NodePrivKeyLen: 4]
---
[UserData: N]
[UserPubKey: 32]
[NodePrivKey: 64]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[ToSign: 120]
[Signature: 64]
```

**Response (Error):**
```
[ID: 16]
[ErrorCode: 4]
[ErrorInfo: variable]
```

### 0x41: VERIFY

Verifica una firma de nodo contra un payload.

**Request:**
```
[Opcode: 4]
[ID: 16]
[ToSignLen: 4]
[SignatureLen: 4]
[NodePubKeyLen: 4]
---
[ToSign: 120]
[Signature: 64]
[NodePubKey: 32]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[Valid: 4] (0 = invalid, 1 = valid)
```

### 0x42: DERIVE_KEY

Deriva una clave Ed25519 a partir de una clave P2P usando Blake2b.

**Request:**
```
[Opcode: 4]
[ID: 16]
[P2PKeyLen: 4]
---
[P2PKey: 64]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[PrivKey: 64]
[PubKey: 32]
```

### 0x43: VERIFY_USER

Verifica una firma del usuario. Extrae la clave pública del usuario del payload.

**Request:**
```
[Opcode: 4]
[ID: 16]
[ToSignLen: 4]
[UserSignatureLen: 4]
---
[ToSign: 120]
[UserSignature: 64]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[Valid: 4] (0 = invalid, 1 = valid)
```

### 0x44: IS_TICKET_FRESH

Verifica si un ticket es reciente (dentro de N segundos desde su creación).

**Request:**
```
[Opcode: 4]
[ID: 16]
[ToSignLen: 4]
[MaxAgeSeconds: 4]
---
[ToSign: 120]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[Fresh: 4] (0 = expired, 1 = fresh)
```

### 0x45: CREATE_KEY_PAIR

Crea un nuevo par de claves Ed25519.

**Request:**
```
[Opcode: 4]
[ID: 16]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[PubKey: 32]
[PrivKey: 64]
```

### 0x46: SIGN_PAYLOAD

Firma un payload arbitrario con una clave privada.

**Request:**
```
[Opcode: 4]
[ID: 16]
[ToSignLen: 4]
[PrivKeyLen: 4]
---
[ToSign: N]
[PrivKey: 64]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[Signature: 64]
```

### 0x47: VALIDATE_TICKET

Validación completa de un ticket (verificación de firma del nodo + usuario + frescura).

**Request:**
```
[Opcode: 4]
[ID: 16]
[ToSignLen: 4]
[SignatureLen: 4]
[NodePubKeyLen: 4]
[UserSignatureLen: 4]
[MaxAgeSeconds: 4]
---
[ToSign: 120]
[Signature: 64]
[NodePubKey: 32]
[UserSignature: 64]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[Valid: 4] (0 = invalid, 1 = all checks passed)
```

### 0x48: GET_PUBLIC_KEY

Obtiene la clave pública derivada de una clave P2P.

**Request:**
```
[Opcode: 4]
[ID: 16]
[P2PKeyLen: 4]
---
[P2PKey: 64]
```

**Response (Success):**
```
[ID: 16]
[Status: 4] (0 = success)
[PubKey: 32]
```

## Error Codes

Los códigos de error siguen estos rangos:

- **1100-1199**: Routing (framing, opcode dispatch)
- **1200-1299**: Parser (request parsing failures)
- **1300-1399**: Builder (outgoing request generation)
- **2100-2199**: Business (validation, auth, permissions)
- **3100-3199**: Storage (crypto operations, random source)
- **9000-9099**: Internal (unexpected failures)

## Payload Structure (Composed Ticket)

El payload de 120 bytes tiene esta estructura:
```
[Timestamp: 8]        (bytes 0-7)    Unix timestamp
[NodeID: 16]          (bytes 8-23)   Random node identifier
[NodePubKey: 32]      (bytes 24-55)  Node public key
[UserPubKey: 32]      (bytes 56-87)  User public key
[UserDataHash: 32]    (bytes 88-119) Blake2b-256 of user data
```
