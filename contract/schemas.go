package contract

import "embed"

//go:embed 0.1.0/*.schema.json
var schemas embed.FS

// ReadSchema returns a copy of the bundled schema with the given filename.
func ReadSchema(name string) ([]byte, error) {
	return schemas.ReadFile("0.1.0/" + name)
}
