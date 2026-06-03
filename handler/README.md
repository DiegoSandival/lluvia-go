# Lluvia Handler

El handler es el componente principal que procesa mensajes de protocolo lluvia y ejecuta operaciones criptográficas de identidad.

## Estructura

- `handler.go`: CentralHandler que implementa todas las operaciones criptográficas
- `router.go`: ProcessRequest que despacha mensajes según opcode
- `errors.go`: Funciones auxiliares para manejo de errores

## Uso Básico

```go
package main

import (
    handler "github.com/DiegoSandival/lluvia/handler"
    protocol "github.com/DiegoSandival/lluvia/protocol"
)

func main() {
    // Crear instancias
    h := handler.NewCentralHandler()
    parser := protocol.NewProtocolParser()
    
    // Procesar un mensaje
    response := handler.ProcessRequest(messageBytes, parser, h)
    
    // Enviar respuesta al cliente
    // ...
}
```

## Operaciones Disponibles

### ComposeAndSign (0x40)
Compone un payload de identidad de 120 bytes y lo firma.

```go
response := h.ComposeAndSign(parser, msg)
```

### Verify (0x41)
Verifica una firma de nodo.

```go
response := h.Verify(parser, msg)
```

### DeriveKey (0x42)
Deriva una clave Ed25519 de una clave P2P.

```go
response := h.DeriveKey(parser, msg)
```

### VerifyUser (0x43)
Verifica la firma del usuario.

```go
response := h.VerifyUser(parser, msg)
```

### IsTicketFresh (0x44)
Verifica que un ticket sea reciente.

```go
response := h.IsTicketFresh(parser, msg)
```

### CreateKeyPair (0x45)
Crea un nuevo par de claves.

```go
response := h.CreateKeyPair(parser, msg)
```

### SignPayload (0x46)
Firma un payload arbitrario.

```go
response := h.SignPayload(parser, msg)
```

### ValidateTicket (0x47)
Validación completa de un ticket (nodo + usuario + frescura).

```go
response := h.ValidateTicket(parser, msg)
```

### GetPublicKey (0x48)
Obtiene la clave pública derivada de una P2P.

```go
response := h.GetPublicKey(parser, msg)
```

## Router

La función `ProcessRequest` maneja el despacho automático:

```go
response := handler.ProcessRequest(msg, parser, h)
```

Valida el opcode y despacha a la función apropiada. Si el opcode es desconocido o el mensaje es inválido, devuelve un mensaje de error automáticamente.

## Caching

El handler puede cachear claves derivadas para mejorar el rendimiento:

```go
// Guardar clave en cache
h.CacheDerivedKey(hash, privKey, pubKey)

// Recuperar del cache
privKey, pubKey, found := h.GetCachedDerivedKey(hash)

// Limpiar cache
h.ClearCache()
```

## Manejo de Errores

Todos los errores se devuelven en el formato estándar de lluvia:

```
[ID: 16][ErrorCode: 4][ErrorInfo: variable]
```

Los códigos de error están definidos en `protocol/errors.go` y siguen un esquema jerárquico por capa.
