package main

import (
	"database/sql"
	"net/http"
)

func handler(db *sql.DB, r *http.Request) {
	id := r.FormValue("id")
	db.Query("SELECT * FROM t WHERE id = " + id)
}
