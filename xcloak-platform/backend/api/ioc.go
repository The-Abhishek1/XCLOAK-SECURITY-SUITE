package api

import (
	"fmt"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// CreateIOC adds a new indicator of compromise for the tenant.
//
// @Summary      Create IOC
// @Tags         ioc
// @Accept       json
// @Produce      json
// @Param        body  body      models.IOC  true  "IOC definition"
// @Success      200   {object}  map[string]string
// @Failure      400   {object}  map[string]string
// @Failure      500   {object}  map[string]string
// @Security     BearerAuth
// @Router       /api/iocs [post]
func CreateIOC(c *gin.Context) {

	var ioc models.IOC

	if err := c.ShouldBindJSON(&ioc); err != nil {

		c.JSON(400, gin.H{
			"error": err.Error(),
		})

		return
	}

	err := services.CreateIOC(ioc, tenantIDFromContext(c))

	if err != nil {

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "IOC Created",
	})
}

func GetIOCs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))    // #nosec G104 -- error is intentionally ignored at this call site
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50")) // #nosec G104 -- error is intentionally ignored at this call site
	search := c.Query("search")
	iocType := c.Query("type")

	result, err := repositories.GetIOCsPaged(tenantIDFromContext(c), page, limit, search, iocType)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, result)
}

func GetIOCByID(c *gin.Context) {

	id := c.Param("id")

	ioc, err := services.GetIOCByID(id, tenantIDFromContext(c))

	if err != nil {

		c.JSON(404, gin.H{
			"error": "IOC not found",
		})

		return
	}

	c.JSON(200, ioc)
}

func UpdateIOC(c *gin.Context) {

	id := c.Param("id")

	var ioc models.IOC

	if err := c.ShouldBindJSON(&ioc); err != nil {

		c.JSON(400, gin.H{
			"error": err.Error(),
		})

		return
	}

	err := services.UpdateIOC(
		id,
		ioc,
		tenantIDFromContext(c),
	)

	if err != nil {

		if err == repositories.ErrIOCNotFound {
			c.JSON(404, gin.H{"error": "ioc not found"})
			return
		}

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "IOC Updated",
	})
}

func DeleteIOC(c *gin.Context) {

	id := c.Param("id")

	err := services.DeleteIOC(id, tenantIDFromContext(c))

	if err != nil {

		if err == repositories.ErrIOCNotFound {
			c.JSON(404, gin.H{"error": "ioc not found"})
			return
		}

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	username, _ := c.Get("username")
	services.LogTenantEvent(tenantIDFromContext(c), "IOC_DELETE", fmt.Sprintf("id=%s", id), fmt.Sprintf("%v", username))
	c.JSON(200, gin.H{
		"message": "IOC Deleted",
	})
}

func EnableIOC(c *gin.Context) {

	id := c.Param("id")

	err := services.EnableIOC(id, tenantIDFromContext(c))

	if err != nil {

		if err == repositories.ErrIOCNotFound {
			c.JSON(404, gin.H{"error": "ioc not found"})
			return
		}

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "IOC Enabled",
	})
}

func DisableIOC(c *gin.Context) {

	id := c.Param("id")

	err := services.DisableIOC(id, tenantIDFromContext(c))

	if err != nil {

		if err == repositories.ErrIOCNotFound {
			c.JSON(404, gin.H{"error": "ioc not found"})
			return
		}

		c.JSON(500, gin.H{
			"error": err.Error(),
		})

		return
	}

	c.JSON(200, gin.H{
		"message": "IOC Disabled",
	})
}
