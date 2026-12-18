package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"xcloak-platform/database"
)

const fceNotificationPageSize = 100

func withFCENotificationUser(ctx context.Context, tenantID, userID int, fn func(*sql.Tx) error) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.fce_notification_user_id',$1,true)`, strconv.Itoa(userID)); err != nil {
			return err
		}
		return fn(tx)
	})
}

func GetFCENotifications(c *gin.Context) {
	var before int64
	if value := c.Query("before_id"); value != "" {
		var err error
		before, err = strconv.ParseInt(value, 10, 32)
		if err != nil || before <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid notification cursor"})
			return
		}
	}

	ctx, tid, uid := c.Request.Context(), tenantIDFromContext(c), userIDFromContext(c)
	var result json.RawMessage
	var unread int64
	var next *int
	err := withFCENotificationUser(ctx, tid, uid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
			WITH page AS (
				SELECT n.id, n.event_type, n.title, n.message, n.severity, n.framework_id, n.control_id,
				       COALESCE(n.read,false) OR r.notification_id IS NOT NULL AS read,
				       n.created_at AT TIME ZONE 'UTC' AS created_at
				FROM fce_notifications n
				LEFT JOIN fce_notification_receipts r
				  ON r.tenant_id=n.tenant_id AND r.notification_id=n.id AND r.user_id=$2
				WHERE n.tenant_id=$1
				  AND ($3=0 OR (COALESCE(n.created_at,'-infinity'::timestamp),n.id) < (
				         SELECT COALESCE(created_at,'-infinity'::timestamp),id
				         FROM fce_notifications WHERE tenant_id=$1 AND id=$3))
				ORDER BY n.created_at DESC NULLS LAST,n.id DESC LIMIT $4
			), displayed AS (
				SELECT * FROM page ORDER BY created_at DESC NULLS LAST,id DESC LIMIT $5
			)
			SELECT (SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY p.created_at DESC NULLS LAST,p.id DESC),'[]'::jsonb)
			        FROM displayed p),
			       (SELECT COUNT(*) FROM fce_notifications n WHERE n.tenant_id=$1 AND n.read IS NOT TRUE
			        AND NOT EXISTS (SELECT 1 FROM fce_notification_receipts r
			                        WHERE r.tenant_id=n.tenant_id AND r.user_id=$2 AND r.notification_id=n.id)),
			       CASE WHEN (SELECT COUNT(*) FROM page)>$5 THEN
			           (SELECT id FROM displayed ORDER BY created_at ASC NULLS FIRST,id ASC LIMIT 1)
			       END
		`, tid, uid, before, fceNotificationPageSize+1, fceNotificationPageSize).Scan(&result, &unread, &next)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load framework notifications"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Unread-Notification-Count", strconv.FormatInt(unread, 10))
	c.Header("X-Can-Mark-Notifications", strconv.FormatBool(uid > 0))
	if next != nil {
		c.Header("X-Next-Notification-ID", strconv.Itoa(*next))
	}
	c.JSON(http.StatusOK, result)
}

func PatchFCENotificationsRead(c *gin.Context) {
	ctx, tid, uid := c.Request.Context(), tenantIDFromContext(c), userIDFromContext(c)
	if uid <= 0 {
		c.JSON(http.StatusForbidden, gin.H{"error": "a user account is required to mark notifications read"})
		return
	}

	// Older clients sent an empty object or body for mark-all. The inbox
	// sends explicit IDs so it acknowledges only the notifications displayed.
	var body *struct {
		IDs json.RawMessage `json:"ids"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 8<<10))
	decoder.DisallowUnknownFields()
	var ids []int
	if err := decoder.Decode(&body); !errors.Is(err, io.EOF) {
		var extra json.RawMessage
		if err != nil || body == nil || !errors.Is(decoder.Decode(&extra), io.EOF) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "provide a notification acknowledgement object"})
			return
		}
		if len(body.IDs) != 0 {
			if err := json.Unmarshal(body.IDs, &ids); err != nil || ids == nil || len(ids) > fceNotificationPageSize {
				c.JSON(http.StatusBadRequest, gin.H{"error": "provide up to 100 notification IDs"})
				return
			}
			for _, id := range ids {
				if id <= 0 || id > math.MaxInt32 {
					c.JSON(http.StatusBadRequest, gin.H{"error": "invalid notification ID"})
					return
				}
			}
		}
	}
	err := withFCENotificationUser(ctx, tid, uid, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO fce_notification_receipts (tenant_id,user_id,notification_id)
			SELECT tenant_id,$2,id FROM fce_notifications
			WHERE tenant_id=$1 AND read IS NOT TRUE AND ($3::integer[] IS NULL OR id=ANY($3))
			ON CONFLICT DO NOTHING
		`, tid, uid, pq.Array(ids))
		return err
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not mark framework notifications read"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
