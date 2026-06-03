package protocol

import "errors"

type ErrorCode uint32

const (
	ErrorCodeOpcodeFrameTooShort ErrorCode = 1100
	ErrorCodeUnknownOpcode       ErrorCode = 1101
)

const (
	ErrorCodeComposeAndSignReqTooShort   ErrorCode = 1200
	ErrorCodeComposeAndSignReqIncomplete ErrorCode = 1201
	ErrorCodeVerifyReqTooShort           ErrorCode = 1202
	ErrorCodeVerifyReqIncomplete         ErrorCode = 1203
	ErrorCodeDeriveKeyReqTooShort        ErrorCode = 1204
	ErrorCodeDeriveKeyReqIncomplete      ErrorCode = 1205
	ErrorCodeVerifyUserReqTooShort       ErrorCode = 1206
	ErrorCodeVerifyUserReqIncomplete     ErrorCode = 1207
	ErrorCodeIsTicketFreshReqTooShort    ErrorCode = 1208
	ErrorCodeIsTicketFreshReqIncomplete  ErrorCode = 1209
	ErrorCodeCreateKeyPairReqTooShort    ErrorCode = 1210
	ErrorCodeSignPayloadReqTooShort      ErrorCode = 1211
	ErrorCodeSignPayloadReqIncomplete    ErrorCode = 1212
	ErrorCodeValidateTicketReqTooShort   ErrorCode = 1213
	ErrorCodeValidateTicketReqIncomplete ErrorCode = 1214
	ErrorCodeGetPublicKeyReqTooShort     ErrorCode = 1215
	ErrorCodeGetPublicKeyReqIncomplete   ErrorCode = 1216
)

const (
	ErrorCodeRequestIDGenerationFailed ErrorCode = 1300
	ErrorCodeKeyGenerationFailed       ErrorCode = 1301
)

const (
	ErrorCodeInvalidKeySize       ErrorCode = 2100
	ErrorCodeAuthenticationFailed ErrorCode = 2101
	ErrorCodeInvalidSignature     ErrorCode = 2102
	ErrorCodeTicketExpired        ErrorCode = 2103
	ErrorCodePayloadHashMismatch  ErrorCode = 2104
)

const (
	ErrorCodeRandomSourceFailed    ErrorCode = 3100
	ErrorCodeCryptoOperationFailed ErrorCode = 3101
	ErrorCodeConfigLoadFailed      ErrorCode = 3102
	ErrorCodeStartupInitFailed     ErrorCode = 3103
)

const (
	ErrorCodeInternalUnexpected ErrorCode = 9000
)

var (
	ErrMessageTooShort        = errors.New("message too short")
	ErrMessageIncomplete      = errors.New("message incomplete")
	ErrRandomSourceFailure    = errors.New("random source failure")
	ErrUnknownProtocolFailure = errors.New("unknown protocol failure")
)

type ErrorDefinition struct {
	Code        ErrorCode
	Name        string
	Layer       string
	Description string
	Operations  string
}

var CentralErrorCatalog = []ErrorDefinition{
	{Code: ErrorCodeOpcodeFrameTooShort, Name: "OPCODE_FRAME_TOO_SHORT", Layer: "routing", Description: "El mensaje no tiene los 4 bytes necesarios para leer el opcode.", Operations: "global"},
	{Code: ErrorCodeUnknownOpcode, Name: "UNKNOWN_OPCODE", Layer: "routing", Description: "El opcode no pertenece al rango soportado por el servidor.", Operations: "global"},
	{Code: ErrorCodeComposeAndSignReqTooShort, Name: "COMPOSE_AND_SIGN_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en COMPOSE_AND_SIGN.", Operations: "compose_and_sign"},
	{Code: ErrorCodeComposeAndSignReqIncomplete, Name: "COMPOSE_AND_SIGN_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en COMPOSE_AND_SIGN.", Operations: "compose_and_sign"},
	{Code: ErrorCodeVerifyReqTooShort, Name: "VERIFY_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en VERIFY.", Operations: "verify"},
	{Code: ErrorCodeVerifyReqIncomplete, Name: "VERIFY_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en VERIFY.", Operations: "verify"},
	{Code: ErrorCodeDeriveKeyReqTooShort, Name: "DERIVE_KEY_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en DERIVE_KEY.", Operations: "derive_key"},
	{Code: ErrorCodeDeriveKeyReqIncomplete, Name: "DERIVE_KEY_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en DERIVE_KEY.", Operations: "derive_key"},
	{Code: ErrorCodeVerifyUserReqTooShort, Name: "VERIFY_USER_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en VERIFY_USER.", Operations: "verify_user"},
	{Code: ErrorCodeVerifyUserReqIncomplete, Name: "VERIFY_USER_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en VERIFY_USER.", Operations: "verify_user"},
	{Code: ErrorCodeIsTicketFreshReqTooShort, Name: "IS_TICKET_FRESH_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en IS_TICKET_FRESH.", Operations: "is_ticket_fresh"},
	{Code: ErrorCodeIsTicketFreshReqIncomplete, Name: "IS_TICKET_FRESH_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en IS_TICKET_FRESH.", Operations: "is_ticket_fresh"},
	{Code: ErrorCodeCreateKeyPairReqTooShort, Name: "CREATE_KEY_PAIR_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en CREATE_KEY_PAIR.", Operations: "create_key_pair"},
	{Code: ErrorCodeSignPayloadReqTooShort, Name: "SIGN_PAYLOAD_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en SIGN_PAYLOAD.", Operations: "sign_payload"},
	{Code: ErrorCodeSignPayloadReqIncomplete, Name: "SIGN_PAYLOAD_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en SIGN_PAYLOAD.", Operations: "sign_payload"},
	{Code: ErrorCodeValidateTicketReqTooShort, Name: "VALIDATE_TICKET_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en VALIDATE_TICKET.", Operations: "validate_ticket"},
	{Code: ErrorCodeValidateTicketReqIncomplete, Name: "VALIDATE_TICKET_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en VALIDATE_TICKET.", Operations: "validate_ticket"},
	{Code: ErrorCodeGetPublicKeyReqTooShort, Name: "GET_PUBLIC_KEY_REQ_TOO_SHORT", Layer: "parser", Description: "Cabecera fija incompleta en GET_PUBLIC_KEY.", Operations: "get_public_key"},
	{Code: ErrorCodeGetPublicKeyReqIncomplete, Name: "GET_PUBLIC_KEY_REQ_INCOMPLETE", Layer: "parser", Description: "Payload variable incompleto en GET_PUBLIC_KEY.", Operations: "get_public_key"},
	{Code: ErrorCodeRequestIDGenerationFailed, Name: "REQUEST_ID_GENERATION_FAILED", Layer: "builder", Description: "Fallo al generar el ID aleatorio de un request saliente.", Operations: "compose_and_sign,create_key_pair"},
	{Code: ErrorCodeKeyGenerationFailed, Name: "KEY_GENERATION_FAILED", Layer: "builder", Description: "Fallo al generar keys criptográficas.", Operations: "create_key_pair,derive_key"},
	{Code: ErrorCodeInvalidKeySize, Name: "INVALID_KEY_SIZE", Layer: "business", Description: "Tamaño de clave inválido para la operación.", Operations: "verify,verify_user,derive_key"},
	{Code: ErrorCodeAuthenticationFailed, Name: "AUTHENTICATION_FAILED", Layer: "business", Description: "La autenticación falló durante la verificación.", Operations: "verify,verify_user"},
	{Code: ErrorCodeInvalidSignature, Name: "INVALID_SIGNATURE", Layer: "business", Description: "La firma no es válida para el payload.", Operations: "verify,verify_user"},
	{Code: ErrorCodeTicketExpired, Name: "TICKET_EXPIRED", Layer: "business", Description: "El ticket ha expirado.", Operations: "is_ticket_fresh,validate_ticket"},
	{Code: ErrorCodePayloadHashMismatch, Name: "PAYLOAD_HASH_MISMATCH", Layer: "business", Description: "El hash del payload no coincide.", Operations: "verify,verify_user"},
	{Code: ErrorCodeRandomSourceFailed, Name: "RANDOM_SOURCE_FAILED", Layer: "storage", Description: "Falló la fuente de entropía.", Operations: "compose_and_sign,create_key_pair,derive_key"},
	{Code: ErrorCodeCryptoOperationFailed, Name: "CRYPTO_OPERATION_FAILED", Layer: "storage", Description: "Operación criptográfica falló.", Operations: "compose_and_sign,verify,derive_key,sign_payload"},
	{Code: ErrorCodeConfigLoadFailed, Name: "CONFIG_LOAD_FAILED", Layer: "startup", Description: "Falló la lectura de configuración.", Operations: "startup"},
	{Code: ErrorCodeStartupInitFailed, Name: "STARTUP_INIT_FAILED", Layer: "startup", Description: "Falló la inicialización del componente.", Operations: "startup"},
	{Code: ErrorCodeInternalUnexpected, Name: "INTERNAL_UNEXPECTED", Layer: "internal", Description: "Fallo no clasificado o estado imposible detectado.", Operations: "global"},
}

type ErrorResult struct {
	ID      []byte
	ErrorID uint32
	Info    []byte
}

func (p *ProtocolParser) ErrorResultBytes(id []byte, errorID uint32, info []byte) []byte {
	normalizedID := normalizeID(id)
	result := make([]byte, 16+4+len(info))
	copy(result[:16], normalizedID)
	putUint32(result[16:20], errorID)
	copy(result[20:], info)
	return result
}

func normalizeID(id []byte) []byte {
	normalized := make([]byte, 16)
	if len(id) > 0 {
		n := copy(normalized, id)
		if n < 16 {
			// Padding con ceros el resto
			for i := n; i < 16; i++ {
				normalized[i] = 0x00
			}
		}
	}
	return normalized
}

func putUint32(b []byte, v uint32) {
	_ = b[3]
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}

func ParseRequestErrorCode(opcode byte, err error) ErrorCode {
	if err == ErrMessageTooShort {
		return ErrorCodeOpcodeFrameTooShort
	}
	if err == ErrMessageIncomplete {
		return ErrorCodeOpcodeFrameTooShort
	}
	return ErrorCodeInternalUnexpected
}
