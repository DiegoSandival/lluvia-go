package handler

import (
	"fmt"

	protocol "github.com/DiegoSandival/lluvia/protocol"
)

// ProcessRequest es la función principal que despacha un mensaje según su opcode.
// Devuelve el resultado en bytes para ser enviado como respuesta.
func ProcessRequest(msg []byte, parser *protocol.ProtocolParser, handler *CentralHandler) []byte {
	// 1. Validar que el mensaje tenga al menos el tamaño del opcode
	if len(msg) < 4 {
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeOpcodeFrameTooShort),
			[]byte("router.opcode"),
		)
	}

	// 2. Despachar según el opcode
	switch parser.Opcode(msg) {
	case protocol.OpcodeComposeAndSign:
		return handler.ComposeAndSign(parser, msg)

	case protocol.OpcodeVerify:
		return handler.Verify(parser, msg)

	case protocol.OpcodeDeriveKey:
		return handler.DeriveKey(parser, msg)

	case protocol.OpcodeVerifyUser:
		return handler.VerifyUser(parser, msg)

	case protocol.OpcodeIsTicketFresh:
		return handler.IsTicketFresh(parser, msg)

	case protocol.OpcodeCreateKeyPair:
		return handler.CreateKeyPair(parser, msg)

	case protocol.OpcodeSignPayload:
		return handler.SignPayload(parser, msg)

	case protocol.OpcodeValidateTicket:
		return handler.ValidateTicket(parser, msg)

	case protocol.OpcodeGetPublicKey:
		return handler.GetPublicKey(parser, msg)

	default:
		info := fmt.Sprintf("router.opcode=0x%02x", parser.Opcode(msg))
		return parser.ErrorResultBytes(
			parser.RequestID(msg),
			uint32(protocol.ErrorCodeUnknownOpcode),
			[]byte(info),
		)
	}
}
