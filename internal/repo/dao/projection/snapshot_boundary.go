// Package projection holds query results that span multiple tables.
package projection

import "time"

// SnapshotBoundary holds the first future policy change, or NULL for an unbounded snapshot.
type SnapshotBoundary struct {
	Next *time.Time
}
