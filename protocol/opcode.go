package protocol

const (
	OpcodeNamespaceMin byte = 0x40
	OpcodeNamespaceMax byte = 0x48

	OpcodeComposeAndSign byte = 0x40
	OpcodeVerify         byte = 0x41
	OpcodeDeriveKey      byte = 0x42
	OpcodeVerifyUser     byte = 0x43
	OpcodeIsTicketFresh  byte = 0x44
	OpcodeCreateKeyPair  byte = 0x45
	OpcodeSignPayload    byte = 0x46
	OpcodeValidateTicket byte = 0x47
	OpcodeGetPublicKey   byte = 0x48
)
