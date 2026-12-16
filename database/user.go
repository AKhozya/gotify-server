package database

import (
	"github.com/gotify/server/v3/model"
	"gorm.io/gorm"
)

// GetUserByName returns the user by the given name or nil.
func (d *GormDatabase) GetUserByName(name string) (*model.User, error) {
	user := new(model.User)
	err := d.DB.Where("name = ?", name).Find(user).Error
	if err == gorm.ErrRecordNotFound {
		err = nil
	}
	if user.Name == name {
		return user, err
	}
	return nil, err
}

// GetUserByOIDC returns the user bound to the given oidc id or nil.
func (d *GormDatabase) GetUserByOIDC(oidcID string) (*model.User, error) {
	user := new(model.User)
	err := d.DB.Where("oidc_id = ?", oidcID).Find(user).Error
	if err == gorm.ErrRecordNotFound {
		err = nil
	}
	if user.OIDCID != nil && *user.OIDCID == oidcID {
		return user, err
	}
	return nil, err
}

// GetUserByID returns the user by the given id or nil.
func (d *GormDatabase) GetUserByID(id uint) (*model.User, error) {
	user := new(model.User)
	err := d.DB.Find(user, id).Error
	if err == gorm.ErrRecordNotFound {
		err = nil
	}
	if user.ID == id {
		return user, err
	}
	return nil, err
}

// CountUser returns the user count which satisfies the given condition.
func (d *GormDatabase) CountUser(condition ...any) (int64, error) {
	c := int64(-1)
	handle := d.DB.Model(new(model.User))
	if len(condition) == 1 {
		handle = handle.Where(condition[0])
	} else if len(condition) > 1 {
		handle = handle.Where(condition[0], condition[1:]...)
	}
	err := handle.Count(&c).Error
	return c, err
}

// GetUsers returns all users.
func (d *GormDatabase) GetUsers() ([]*model.User, error) {
	var users []*model.User
	err := d.DB.Find(&users).Error
	return users, err
}

// DeleteUserByID deletes a user by its id.
func (d *GormDatabase) DeleteUserByID(id uint) error {
	apps, _ := d.GetApplicationsByUser(id)
	for _, app := range apps {
		d.DeleteApplicationByID(app.ID)
	}
	clients, _ := d.GetClientsByUser(id)
	for _, client := range clients {
		d.DeleteClientByID(client.ID)
	}
	pluginConfs, _ := d.GetPluginConfByUser(id)
	for _, conf := range pluginConfs {
		d.DeletePluginConfByID(conf.ID)
	}
	return d.DB.Where("id = ?", id).Delete(&model.User{}).Error
}

// UpdateUser updates a user.
func (d *GormDatabase) UpdateUser(user *model.User) error {
	return d.updateExisting(user)
}

// UpdateUserColumns updates only the given columns of a user and returns the
// stored user after the update, or nil if the user doesn't exist anymore.
func (d *GormDatabase) UpdateUserColumns(user *model.User, columns ...string) (*model.User, error) {
	var stored *model.User
	err := d.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(user).Select(columns).Updates(user).Error; err != nil {
			return err
		}
		// Read the user back instead of checking the affected rows, because
		// mysql doesn't count rows that already have the new values.
		var err error
		stored, err = (&GormDatabase{DB: tx}).GetUserByID(user.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return stored, nil
}

// CreateUser creates a user.
func (d *GormDatabase) CreateUser(user *model.User) error {
	return d.DB.Create(user).Error
}
