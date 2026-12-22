// Package query contains GORM Gen queries for authorization tables.
package query

import "gorm.io/gorm"

// ForAttributes binds only the generated attribute query to the request's
// connection. Use constructs all table queries, even for a single lookup.
func ForAttributes(db *gorm.DB) attribute {
	return newAttribute(db)
}
