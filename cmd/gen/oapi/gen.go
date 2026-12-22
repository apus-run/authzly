package oapi

// Package oapi generates Go types, Gin server bindings, and HTTP client code
// from api/openapi/openapi.yaml into api/gen/openapi/. Static assets belong
// in the embedded spec but do not extend the Go service or client interfaces.
//
//go:generate go tool oapi-codegen --config=gen.yaml -generate types,spec -o ../../../api/gen/openapi/openapi_types.gen.go ../../../api/openapi/openapi.yaml
//go:generate go tool oapi-codegen --config=gen.yaml -exclude-tags console -generate gin-server -o ../../../api/gen/openapi/openapi_api.gen.go ../../../api/openapi/openapi.yaml
//go:generate go tool oapi-codegen --config=gen.yaml -exclude-tags console -generate client -o ../../../api/gen/openapi/openapi_client.gen.go ../../../api/openapi/openapi.yaml
