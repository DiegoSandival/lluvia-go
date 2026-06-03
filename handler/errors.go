package handler

import (
	protocol "github.com/DiegoSandival/lluvia/protocol"
)

// errorFromPayload genera un mensaje de error basado en el payload y código de error
func errorFromPayload(parser *protocol.ProtocolParser, payload []byte, code protocol.ErrorCode, info string) []byte {
	return parser.ErrorResultBytes(parser.RequestID(payload), uint32(code), []byte(info))
}

// errorWithID genera un mensaje de error con un ID específico
func errorWithID(parser *protocol.ProtocolParser, id []byte, code protocol.ErrorCode, info string) []byte {
	return parser.ErrorResultBytes(id, uint32(code), []byte(info))
}

// requestParseError genera un mensaje de error para fallos de parsificación
func requestParseError(parser *protocol.ProtocolParser, payload []byte, opcode byte, err error, info string) []byte {
	code := protocol.ParseRequestErrorCode(opcode, err)
	return parser.ErrorResultBytes(parser.RequestID(payload), uint32(code), []byte(info))
}
