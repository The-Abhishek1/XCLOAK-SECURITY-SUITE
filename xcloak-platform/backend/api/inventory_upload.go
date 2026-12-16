package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
)

func readInventoryUpload[T any](c *gin.Context, kind string) ([]T, bool) {
	return readInventoryPayload[[]T](c, kind)
}

func readInventoryPayload[T any](c *gin.Context, kind string) (T, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<20)
	decoder := json.NewDecoder(c.Request.Body)
	var rows T
	err := decoder.Decode(&rows)
	if err == nil {
		if next := decoder.Decode(new(json.RawMessage)); next != io.EOF {
			err = next
			if err == nil {
				err = errors.New("multiple inventory upload values")
			}
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": kind + " upload exceeds 16 MiB"})
		} else {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid " + kind + " upload"})
		}
		var zero T
		return zero, false
	}
	return rows, true
}
