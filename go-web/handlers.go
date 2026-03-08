package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/sessions"
	"golang.org/x/crypto/bcrypt"
)

const (
	MaxUploadSize = 10 << 20
	SessionName   = "session"
)

var (
	infoLogger  *log.Logger
	errorLogger *log.Logger
)

func init() {
	infoLogger = log.New(os.Stdout, "INFO: ", log.Ldate|log.Ltime|log.Lshortfile)
	errorLogger = log.New(os.Stderr, "ERROR: ", log.Ldate|log.Ltime|log.Lshortfile)
}

func getSession(r *http.Request) (*sessions.Session, error) {
	session, err := store.Get(r, SessionName)
	if err != nil {
		errorLogger.Printf("Session error: %v", err)
		return nil, err
	}
	return session, nil
}

func getUserFromSession(r *http.Request) (string, bool) {
	session, err := getSession(r)
	if err != nil {
		return "", false
	}
	user, ok := session.Values["user"].(string)
	return user, ok && user != ""
}

func getRoleFromSession(r *http.Request) string {
	session, err := getSession(r)
	if err != nil {
		return ""
	}
	role, _ := session.Values["role"].(string)
	return role
}

// Review struct for product reviews
type Review struct {
	ID        int
	ProductID int
	Username  string
	Rating    int
	Comment   string
	CreatedAt string
}

type Coupon struct {
	ID            int
	Code          string
	DiscountType  string
	DiscountValue int
	MinPurchase   int
	ValidUntil    string
	Active        bool
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := getUserFromSession(r)
		if !ok || user == "" {
			infoLogger.Printf("Unauthorized access attempt to %s", r.URL.Path)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

func adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		role := getRoleFromSession(r)
		if role != "admin" {
			infoLogger.Printf("Admin access denied for role '%s' at %s", role, r.URL.Path)
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
		next(w, r)
		return
	}
}

func loginPage(w http.ResponseWriter, r *http.Request) {
	errorMsg := r.URL.Query().Get("error")
	data := map[string]interface{}{"error": errorMsg}
	tmpl.ExecuteTemplate(w, "login.html", data)
}

func login(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")

	if username == "" || password == "" {
		http.Redirect(w, r, "/login?error=1", http.StatusSeeOther)
		return
	}

	var hash, role string
	err := db.QueryRow("SELECT password, role FROM users WHERE username=$1", username).Scan(&hash, &role)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		http.Redirect(w, r, "/login?error=invalid", http.StatusSeeOther)
		return
	}

	session, _ := store.Get(r, "session")
	session.Values["user"] = username
	session.Values["role"] = role
	session.Save(r, w)

	if role == "admin" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

func registerPage(w http.ResponseWriter, r *http.Request) {
	errorMsg := r.URL.Query().Get("error")
	data := map[string]interface{}{"error": errorMsg}
	tmpl.ExecuteTemplate(w, "register.html", data)
}

func registerPost(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")

	if username == "" || password == "" || len(password) < 6 {
		http.Redirect(w, r, "/register?error=1", http.StatusSeeOther)
		return
	}

	var exists bool
	err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM users WHERE username=$1)", username).Scan(&exists)
	if err != nil {
		http.Redirect(w, r, "/register?error=2", http.StatusSeeOther)
		return
	}
	if exists {
		http.Redirect(w, r, "/register?error=exists", http.StatusSeeOther)
		return
	}

	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	db.Exec("INSERT INTO users(username,password,role) VALUES($1,$2,'user')", username, string(hash))
	http.Redirect(w, r, "/login?success=1", http.StatusSeeOther)
}

func logout(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	session.Options.MaxAge = -1
	session.Save(r, w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func homePage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	// Get user balance
	var balance int
	if user != "" {
		db.QueryRow("SELECT COALESCE(balance, 0) FROM users WHERE username=$1", user).Scan(&balance)
	}

	rows, _ := db.Query("SELECT id,name,price,image,stock FROM products ORDER BY id DESC LIMIT 8")
	defer rows.Close()
	var products []Product
	for rows.Next() {
		var p Product
		rows.Scan(&p.ID, &p.Name, &p.Price, &p.Image, &p.Stock)
		products = append(products, p)
	}

	data := map[string]interface{}{"products": products, "user": user, "cartCount": cartCount, "balance": balance}
	tmpl.ExecuteTemplate(w, "index.html", data)
}

func aboutPage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	data := map[string]interface{}{"user": user, "cartCount": cartCount}
	tmpl.ExecuteTemplate(w, "about.html", data)
}

func contactPage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)
	success := session.Values["success"]
	session.Values["success"] = nil
	session.Save(r, w)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	data := map[string]interface{}{"user": user, "success": success, "cartCount": cartCount}
	tmpl.ExecuteTemplate(w, "contact.html", data)
}

func contactPost(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	email := r.FormValue("email")
	message := r.FormValue("message")

	if name == "" || email == "" || message == "" {
		http.Redirect(w, r, "/contact?error=1", http.StatusSeeOther)
		return
	}

	db.Exec("INSERT INTO messages(name,email,message,created_at) VALUES($1,$2,$3,NOW())", name, email, message)

	session, _ := store.Get(r, "session")
	session.Values["success"] = "Pesan Anda telah terkirim!"
	session.Save(r, w)
	http.Redirect(w, r, "/contact", http.StatusSeeOther)
}

func searchPage(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	rows, _ := db.Query("SELECT id,name,price,image,stock FROM products WHERE name ILIKE $1 ORDER BY id DESC", "%"+query+"%")
	defer rows.Close()
	var products []Product
	for rows.Next() {
		var p Product
		rows.Scan(&p.ID, &p.Name, &p.Price, &p.Image, &p.Stock)
		products = append(products, p)
	}

	data := map[string]interface{}{"products": products, "query": query, "user": user, "cartCount": cartCount}
	tmpl.ExecuteTemplate(w, "search.html", data)
}

func profilePage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)
	role, _ := session.Values["role"].(string)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	var username string
	db.QueryRow("SELECT username FROM users WHERE username=$1", user).Scan(&username)

	var totalOrders, completedOrders, wishlistCount, balance int
	db.QueryRow("SELECT COUNT(*) FROM orders WHERE username=$1", user).Scan(&totalOrders)
	db.QueryRow("SELECT COUNT(*) FROM orders WHERE username=$1 AND status='done'", user).Scan(&completedOrders)
	db.QueryRow("SELECT COUNT(*) FROM wishlist WHERE user_id=$1", user).Scan(&wishlistCount)
	db.QueryRow("SELECT COALESCE(balance, 0) FROM users WHERE username=$1", user).Scan(&balance)

	data := map[string]interface{}{
		"user":            user,
		"role":            role,
		"username":        username,
		"totalOrders":     totalOrders,
		"completedOrders": completedOrders,
		"cartCount":       cartCount,
		"wishlistCount":   wishlistCount,
		"balance":         balance,
	}
	tmpl.ExecuteTemplate(w, "profile.html", data)
}

func dashboard(w http.ResponseWriter, r *http.Request) {
	rows, _ := db.Query("SELECT id,name,price,image,stock FROM products ORDER BY id")
	defer rows.Close()

	var products []Product
	for rows.Next() {
		var p Product
		rows.Scan(&p.ID, &p.Name, &p.Price, &p.Image, &p.Stock)
		products = append(products, p)
	}

	var totalProducts, totalOrders, totalRevenue, totalUsers int
	db.QueryRow("SELECT COUNT(*) FROM products").Scan(&totalProducts)
	db.QueryRow("SELECT COUNT(*) FROM orders").Scan(&totalOrders)
	db.QueryRow("SELECT COALESCE(SUM(total),0) FROM orders WHERE status != 'cancelled'").Scan(&totalRevenue)
	db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'user'").Scan(&totalUsers)

	rowsOrder, _ := db.Query("SELECT id,username,total,status,created_at FROM orders ORDER BY id DESC LIMIT 5")
	defer rowsOrder.Close()
	type RecentOrder struct {
		ID        int
		Username  string
		Total     int
		Status    string
		CreatedAt string
	}
	var recentOrders []RecentOrder
	for rowsOrder.Next() {
		var o RecentOrder
		rowsOrder.Scan(&o.ID, &o.Username, &o.Total, &o.Status, &o.CreatedAt)
		recentOrders = append(recentOrders, o)
	}

	catRows, _ := db.Query("SELECT id, name FROM categories ORDER BY name")
	defer catRows.Close()
	type Category struct {
		ID   int
		Name string
	}
	var categories []Category
	for catRows.Next() {
		var c Category
		catRows.Scan(&c.ID, &c.Name)
		categories = append(categories, c)
	}

	session, _ := store.Get(r, "session")
	data := map[string]interface{}{
		"user":          session.Values["user"],
		"products":      products,
		"totalProducts": totalProducts,
		"totalOrders":   totalOrders,
		"totalRevenue":  totalRevenue,
		"totalUsers":    totalUsers,
		"recentOrders":  recentOrders,
		"categories":    categories,
	}
	tmpl.ExecuteTemplate(w, "dashboard.html", data)
}

func addProductPage(w http.ResponseWriter, r *http.Request) {
	catRows, _ := db.Query("SELECT id, name FROM categories ORDER BY name")
	defer catRows.Close()
	type Category struct {
		ID   int
		Name string
	}
	var categories []Category
	for catRows.Next() {
		var c Category
		catRows.Scan(&c.ID, &c.Name)
		categories = append(categories, c)
	}
	tmpl.ExecuteTemplate(w, "add_product.html", map[string]interface{}{"categories": categories})
}

func addProductPost(w http.ResponseWriter, r *http.Request) {
	r.ParseMultipartForm(10 << 20)
	name := r.FormValue("name")
	price := r.FormValue("price")
	category := r.FormValue("category")
	stock := r.FormValue("stock")
	description := r.FormValue("description")

	stockInt, _ := strconv.Atoi(stock)

	file, handler, err := r.FormFile("image")
	filename := ""
	if err == nil {
		defer file.Close()
		filename = fmt.Sprintf("%d_%s", time.Now().Unix(), handler.Filename)
		dst, _ := os.Create("uploads/" + filename)
		defer dst.Close()
		io.Copy(dst, file)
	}

	if filename != "" {
		db.Exec("INSERT INTO products(name,price,image,category,stock,description) VALUES($1,$2,$3,$4,$5,$6)", name, price, filename, category, stockInt, description)
	} else {
		db.Exec("INSERT INTO products(name,price,category,stock,description) VALUES($1,$2,$3,$4,$5)", name, price, category, stockInt, description)
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func deleteProduct(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db.Exec("DELETE FROM products WHERE id=$1", id)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func editProductPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	var p Product
	err := db.QueryRow("SELECT id,name,price,image,category,stock,description FROM products WHERE id=$1", id).Scan(&p.ID, &p.Name, &p.Price, &p.Image, &p.Category, &p.Stock, &p.Description)
	if err != nil {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	catRows, _ := db.Query("SELECT id, name FROM categories ORDER BY name")
	defer catRows.Close()
	type Category struct {
		ID   int
		Name string
	}
	var categories []Category
	for catRows.Next() {
		var c Category
		catRows.Scan(&c.ID, &c.Name)
		categories = append(categories, c)
	}

	data := map[string]interface{}{"product": p, "categories": categories}
	tmpl.ExecuteTemplate(w, "edit_product.html", data)
}

func editProductPost(w http.ResponseWriter, r *http.Request) {
	r.ParseMultipartForm(10 << 20)
	id := r.FormValue("id")
	name := r.FormValue("name")
	price := r.FormValue("price")
	category := r.FormValue("category")
	stock := r.FormValue("stock")
	description := r.FormValue("description")

	stockInt, _ := strconv.Atoi(stock)

	file, handler, err := r.FormFile("image")
	var filename string
	if err == nil {
		defer file.Close()
		filename = fmt.Sprintf("%d_%s", time.Now().Unix(), handler.Filename)
		dst, _ := os.Create("uploads/" + filename)
		defer dst.Close()
		io.Copy(dst, file)
		db.Exec("UPDATE products SET name=$1, price=$2, image=$3, category=$4, stock=$5, description=$6 WHERE id=$7", name, price, filename, category, stockInt, description, id)
	} else {
		db.Exec("UPDATE products SET name=$1, price=$2, category=$3, stock=$4, description=$5 WHERE id=$6", name, price, category, stockInt, description, id)
	}

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func messagesPage(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT id,name,email,message,created_at FROM messages ORDER BY id DESC")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	type Message struct {
		ID        int
		Name      string
		Email     string
		Message   string
		CreatedAt string
	}

	var messages []Message
	for rows.Next() {
		var m Message
		rows.Scan(&m.ID, &m.Name, &m.Email, &m.Message, &m.CreatedAt)
		messages = append(messages, m)
	}

	session, _ := store.Get(r, "session")
	data := map[string]interface{}{"user": session.Values["user"], "messages": messages}
	tmpl.ExecuteTemplate(w, "messages.html", data)
}

func adminOrdersPage(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`
	SELECT id, username, COALESCE(fullname,'') as fullname, COALESCE(address,'') as address, 
	COALESCE(phone,'') as phone, total, status, COALESCE(payment_proof,'') as payment_proof, created_at 
	FROM orders ORDER BY id DESC`)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()

	type Order struct {
		ID           int
		Username     string
		Fullname     string
		Address      string
		Phone        string
		Total        int
		Status       string
		PaymentProof string
		CreatedAt    string
		Notify       bool
	}

	var orders []Order
	for rows.Next() {
		var o Order
		err := rows.Scan(&o.ID, &o.Username, &o.Fullname, &o.Address, &o.Phone, &o.Total, &o.Status, &o.PaymentProof, &o.CreatedAt)
		if err != nil {
			continue
		}
		if o.Status == "paid" {
			o.Notify = true
		}
		orders = append(orders, o)
	}

	tmpl.ExecuteTemplate(w, "admin_orders.html", orders)
}

func adminOrderDetailPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")

	var fullname, address, phone, status, paymentProof string
	err := db.QueryRow("SELECT fullname, address, phone, status, COALESCE(payment_proof,'') FROM orders WHERE id=$1", id).Scan(&fullname, &address, &phone, &status, &paymentProof)
	if err != nil {
		http.Error(w, "Order not found", 404)
		return
	}

	rows, err := db.Query("SELECT product_name, price, qty, subtotal FROM order_items WHERE order_id=$1", id)
	if err != nil {
		http.Error(w, "Items not found", 500)
		return
	}
	defer rows.Close()

	type Item struct {
		Name     string
		Price    int
		Qty      int
		Subtotal int
	}

	var items []Item
	total := 0
	for rows.Next() {
		var i Item
		rows.Scan(&i.Name, &i.Price, &i.Qty, &i.Subtotal)
		items = append(items, i)
		total += i.Subtotal
	}

	data := map[string]interface{}{
		"ID": id, "items": items, "total": total,
		"fullname": fullname, "address": address, "phone": phone,
		"status": status, "PaymentProof": paymentProof,
	}

	tmpl.ExecuteTemplate(w, "admin_order_detail.html", data)
}

func shopPage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)
	role, _ := session.Values["role"].(string)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	category := r.URL.Query().Get("category")
	minPrice := r.URL.Query().Get("min_price")
	maxPrice := r.URL.Query().Get("max_price")

	query := "SELECT id,name,price,image,stock,category FROM products WHERE 1=1"
	args := []interface{}{}

	if category != "" {
		query += " AND category = $1"
		args = append(args, category)
	}
	if minPrice != "" {
		if len(args) > 0 {
			query += fmt.Sprintf(" AND price >= $%d", len(args)+1)
		} else {
			query += " AND price >= $1"
		}
		args = append(args, minPrice)
	}
	if maxPrice != "" {
		if len(args) > 0 {
			query += fmt.Sprintf(" AND price <= $%d", len(args)+1)
		} else {
			query += " AND price <= $1"
		}
		args = append(args, maxPrice)
	}

	query += " ORDER BY id DESC"

	rows, _ := db.Query(query, args...)
	defer rows.Close()
	var products []Product
	for rows.Next() {
		var p Product
		rows.Scan(&p.ID, &p.Name, &p.Price, &p.Image, &p.Stock, &p.Category)
		products = append(products, p)
	}

	catRows, _ := db.Query("SELECT id, name FROM categories ORDER BY name")
	defer catRows.Close()
	type Category struct {
		ID   int
		Name string
	}
	var categories []Category
	for catRows.Next() {
		var c Category
		catRows.Scan(&c.ID, &c.Name)
		categories = append(categories, c)
	}

	type Order struct {
		ID        int
		Total     int
		Status    string
		CreatedAt string
	}
	var orders []Order
	if role != "admin" {
		rowsOrder, _ := db.Query("SELECT id,total,status,created_at FROM orders WHERE username=$1 ORDER BY id DESC", user)
		defer rowsOrder.Close()
		for rowsOrder.Next() {
			var o Order
			rowsOrder.Scan(&o.ID, &o.Total, &o.Status, &o.CreatedAt)
			orders = append(orders, o)
		}
	}

	data := map[string]interface{}{
		"products":   products,
		"categories": categories,
		"orders":     orders,
		"user":       user,
		"role":       role,
		"cartCount":  cartCount,
		"filter":     map[string]string{"category": category, "minPrice": minPrice, "maxPrice": maxPrice},
	}
	tmpl.ExecuteTemplate(w, "shop.html", data)
}

func productDetailPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")

	var p Product
	err := db.QueryRow("SELECT id,name,price,image,images,description,category,stock FROM products WHERE id=$1", id).Scan(&p.ID, &p.Name, &p.Price, &p.Image, &p.Images, &p.Description, &p.Category, &p.Stock)
	if err != nil {
		http.Redirect(w, r, "/shop", http.StatusSeeOther)
		return
	}

	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	var isWishlisted bool
	if user != "" {
		var count int
		db.QueryRow("SELECT COUNT(*) FROM wishlist WHERE user_id=$1 AND product_id=$2", user, id).Scan(&count)
		isWishlisted = count > 0
	}

	data := map[string]interface{}{
		"product":      p,
		"user":         user,
		"cartCount":    cartCount,
		"isWishlisted": isWishlisted,
	}
	tmpl.ExecuteTemplate(w, "product_detail.html", data)
}

func cartAdd(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role == "admin" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	id := r.URL.Query().Get("id")
	if id == "" {
		http.Redirect(w, r, "/shop", http.StatusSeeOther)
		return
	}

	var p Product
	err := db.QueryRow("SELECT id,name,price,image FROM products WHERE id=$1", id).Scan(&p.ID, &p.Name, &p.Price, &p.Image)
	if err != nil {
		infoLogger.Printf("Product not found: %s", id)
		http.Redirect(w, r, "/shop", http.StatusSeeOther)
		return
	}

	session, err := store.Get(r, "session")
	if err != nil {
		infoLogger.Printf("Session error in cartAdd: %v", err)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	// Initialize cart if nil or not registered properly
	var cart []CartItem
	if cartVal, ok := session.Values["cart"]; ok {
		cart, ok = cartVal.([]CartItem)
		if !ok {
			cart = []CartItem{}
			infoLogger.Printf("Cart type assertion failed, resetting cart")
		}
	} else {
		cart = []CartItem{}
	}

	infoLogger.Printf("Current cart items: %d", len(cart))

	found := false
	for i := range cart {
		if cart[i].ID == p.ID {
			cart[i].Qty++
			cart[i].Subtotal = cart[i].Price * cart[i].Qty
			found = true
			infoLogger.Printf("Updated item %s, new qty: %d", p.Name, cart[i].Qty)
		}
	}

	if !found {
		cart = append(cart, CartItem{ID: p.ID, Name: p.Name, Price: p.Price, Image: p.Image, Qty: 1, Subtotal: p.Price})
		infoLogger.Printf("Added new item: %s", p.Name)
	}

	session.Values["cart"] = cart
	err = session.Save(r, w)
	if err != nil {
		errorLogger.Printf("Session save error in cartAdd: %v", err)
	} else {
		infoLogger.Printf("Session saved successfully, cart has %d items", len(cart))
	}

	http.Redirect(w, r, "/cart", http.StatusSeeOther)
}

func cartPage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	cart, _ := session.Values["cart"].([]CartItem)
	total := 0
	for i := range cart {
		cart[i].Subtotal = cart[i].Price * cart[i].Qty
		total += cart[i].Subtotal
	}

	data := map[string]interface{}{"cart": cart, "total": total}
	tmpl.ExecuteTemplate(w, "cart.html", data)
}

func cartDelete(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	session, _ := store.Get(r, "session")
	cart, _ := session.Values["cart"].([]CartItem)

	newCart := []CartItem{}
	for _, item := range cart {
		if fmt.Sprint(item.ID) != id {
			newCart = append(newCart, item)
		}
	}

	session.Values["cart"] = newCart
	session.Save(r, w)
	http.Redirect(w, r, "/cart", http.StatusSeeOther)
}

func checkoutPage(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role == "admin" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)
	cart, _ := session.Values["cart"].([]CartItem)

	if len(cart) == 0 {
		http.Redirect(w, r, "/cart", http.StatusSeeOther)
		return
	}

	// Get user balance
	var balance int
	db.QueryRow("SELECT COALESCE(balance, 0) FROM users WHERE username=$1", user).Scan(&balance)

	total := 0
	for i := range cart {
		cart[i].Subtotal = cart[i].Price * cart[i].Qty
		total += cart[i].Subtotal
	}

	data := map[string]interface{}{"cart": cart, "total": total, "balance": balance}
	tmpl.ExecuteTemplate(w, "checkout.html", data)
}

func checkoutPost(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role == "admin" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	r.ParseForm()
	fullname := r.FormValue("fullname")
	address := r.FormValue("address")
	phone := r.FormValue("phone")
	paymentMethod := r.FormValue("payment_method")

	if fullname == "" || address == "" || phone == "" {
		http.Error(w, "Please fill all required fields", http.StatusBadRequest)
		return
	}

	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)
	cart, _ := session.Values["cart"].([]CartItem)

	if len(cart) == 0 {
		http.Redirect(w, r, "/cart", http.StatusSeeOther)
		return
	}

	total := 0
	for i := range cart {
		cart[i].Subtotal = cart[i].Price * cart[i].Qty
		total += cart[i].Subtotal
	}

	// Handle payment method
	if paymentMethod == "saldo" {
		// Check if user has enough balance
		var balance int
		db.QueryRow("SELECT COALESCE(balance, 0) FROM users WHERE username=$1", user).Scan(&balance)

		if balance < total {
			http.Redirect(w, r, "/checkout?error=insufficient", http.StatusSeeOther)
			return
		}

		// Deduct from balance
		db.Exec("UPDATE users SET balance = balance - $1 WHERE username=$2", total, user)

		// Record wallet transaction
		db.Exec(`
			INSERT INTO wallet_transactions(username, type, amount, description, order_id, status)
			VALUES($1, 'payment', $2, $3, $4, 'completed')`,
			user, total, fmt.Sprintf("Pembayaran pesanan"), 0)
	}

	var orderID int
	err := db.QueryRow(
		`INSERT INTO orders(username,fullname,address,phone,total,status,payment_method) VALUES($1,$2,$3,$4,$5,'pending',$6) RETURNING id`,
		user, fullname, address, phone, total, paymentMethod,
	).Scan(&orderID)
	if err != nil {
		http.Error(w, "Failed to create order", http.StatusInternalServerError)
		return
	}

	// Update wallet transaction with order_id
	if paymentMethod == "saldo" {
		db.Exec("UPDATE wallet_transactions SET order_id=$1 WHERE username=$2 AND type='payment' AND order_id=0", orderID, user)
	}

	for _, c := range cart {
		db.Exec(`INSERT INTO order_items(order_id,product_id,product_name,price,qty,subtotal) VALUES($1,$2,$3,$4,$5,$6)`, orderID, c.ID, c.Name, c.Price, c.Qty, c.Subtotal)
		db.Exec("UPDATE products SET stock = stock - $1 WHERE id=$2", c.Qty, c.ID)
	}

	session.Values["cart"] = []CartItem{}
	session.Save(r, w)

	// If paid with saldo, auto-update status to paid
	if paymentMethod == "saldo" {
		db.Exec("UPDATE orders SET status='paid' WHERE id=$1", orderID)
		http.Redirect(w, r, "/orders/detail?id="+strconv.Itoa(orderID), http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/orders/detail?id="+strconv.Itoa(orderID), http.StatusSeeOther)
	}
}

func checkoutSuccess(w http.ResponseWriter, r *http.Request) {
	tmpl.ExecuteTemplate(w, "checkout_success.html", nil)
}

func ordersPage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)

	rows, _ := db.Query("SELECT id,total,status,created_at,tracking_number FROM orders WHERE username=$1 AND status != 'cancelled' ORDER BY id DESC", user)
	defer rows.Close()

	type Order struct {
		ID             int
		Total          int
		Status         string
		CreatedAt      string
		TrackingNumber string
	}

	var orders []Order
	for rows.Next() {
		var o Order
		rows.Scan(&o.ID, &o.Total, &o.Status, &o.CreatedAt, &o.TrackingNumber)
		orders = append(orders, o)
	}

	tmpl.ExecuteTemplate(w, "orders.html", orders)
}

func orderDetailPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")

	rows, _ := db.Query("SELECT product_name,price,qty,subtotal FROM order_items WHERE order_id=$1", id)
	defer rows.Close()

	type Item struct {
		Name     string
		Price    int
		Qty      int
		Subtotal int
	}

	var items []Item
	total := 0
	for rows.Next() {
		var i Item
		rows.Scan(&i.Name, &i.Price, &i.Qty, &i.Subtotal)
		items = append(items, i)
		total += i.Subtotal
	}

	var status, paymentProof, trackingNumber, paymentMethod string
	db.QueryRow("SELECT status, COALESCE(payment_proof,''), COALESCE(tracking_number,''), COALESCE(payment_method,'transfer') FROM orders WHERE id=$1", id).Scan(&status, &paymentProof, &trackingNumber, &paymentMethod)

	data := map[string]interface{}{
		"items": items, "total": total, "status": status, "id": id,
		"PaymentProof": paymentProof, "TrackingNumber": trackingNumber,
		"PaymentMethod": paymentMethod,
	}
	tmpl.ExecuteTemplate(w, "order_detail.html", data)
}

func payOrder(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db.Exec("UPDATE orders SET status='paid' WHERE id=$1", id)
	http.Redirect(w, r, "/orders/detail?id="+id, http.StatusSeeOther)
}

func updateOrderStatus(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role != "admin" {
		infoLogger.Printf("Admin access denied for status update at %s", r.URL.Path)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	id := r.URL.Query().Get("id")
	status := r.URL.Query().Get("status")
	trackingNumber := r.URL.Query().Get("tracking_number")

	allowed := map[string]bool{
		"pending": true, "paid": true, "processed": true,
		"shipped": true, "done": true, "cancelled": true,
	}

	if !allowed[status] {
		http.Error(w, "Invalid status", http.StatusBadRequest)
		return
	}

	if trackingNumber != "" {
		db.Exec("UPDATE orders SET status=$1, tracking_number=$2 WHERE id=$3", status, trackingNumber, id)
	} else {
		db.Exec("UPDATE orders SET status=$1 WHERE id=$2", status, id)
	}

	http.Redirect(w, r, "/admin/orders", http.StatusSeeOther)
}

func deleteOrder(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role != "admin" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	id := r.URL.Query().Get("id")
	db.Exec("DELETE FROM order_items WHERE order_id=$1", id)
	db.Exec("DELETE FROM orders WHERE id=$1", id)
	http.Redirect(w, r, "/admin/orders", http.StatusSeeOther)
}

func uploadProof(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	if _, ok := session.Values["user"].(string); !ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	r.ParseMultipartForm(10 << 20)
	orderID := r.FormValue("order_id")

	file, handler, err := r.FormFile("proof")
	if err != nil {
		http.Error(w, "File error", 400)
		return
	}
	defer file.Close()

	filename := fmt.Sprintf("%d_%s", time.Now().Unix(), handler.Filename)
	filepath := "./uploads/" + filename

	dst, err := os.Create(filepath)
	if err != nil {
		http.Error(w, "Cannot save file", 500)
		return
	}
	defer dst.Close()
	io.Copy(dst, file)

	_, err = db.Exec("UPDATE orders SET payment_proof=$1 WHERE id=$2", filename, orderID)
	if err != nil {
		http.Error(w, "DB error", 500)
		return
	}

	http.Redirect(w, r, "/orders/detail?id="+orderID, http.StatusSeeOther)
}

func wishlistPage(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "session")
	user, _ := session.Values["user"].(string)

	cart, _ := session.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cart {
		cartCount += item.Qty
	}

	rows, _ := db.Query(`SELECT p.id, p.name, p.price, p.image, p.stock FROM products p JOIN wishlist w ON p.id = w.product_id WHERE w.user_id = $1 ORDER BY w.id DESC`, user)
	defer rows.Close()

	var products []Product
	for rows.Next() {
		var p Product
		rows.Scan(&p.ID, &p.Name, &p.Price, &p.Image, &p.Stock)
		products = append(products, p)
	}

	data := map[string]interface{}{"products": products, "user": user, "cartCount": cartCount}
	tmpl.ExecuteTemplate(w, "wishlist.html", data)
}

func addToWishlist(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	id := r.URL.Query().Get("id")
	if id == "" {
		http.Redirect(w, r, "/shop", http.StatusSeeOther)
		return
	}

	var count int
	db.QueryRow("SELECT COUNT(*) FROM wishlist WHERE user_id=$1 AND product_id=$2", user, id).Scan(&count)
	if count == 0 {
		db.Exec("INSERT INTO wishlist(user_id, product_id) VALUES($1, $2)", user, id)
	}

	http.Redirect(w, r, "/shop", http.StatusSeeOther)
}

func removeFromWishlist(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	id := r.URL.Query().Get("id")
	db.Exec("DELETE FROM wishlist WHERE user_id=$1 AND product_id=$2", user, id)

	http.Redirect(w, r, "/wishlist", http.StatusSeeOther)
}

// === COUPON FUNCTIONS ===

func couponsPage(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role != "admin" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	rows, _ := db.Query("SELECT id,code,discount_type,discount_value,min_purchase,valid_until,active FROM coupons ORDER BY id DESC")
	defer rows.Close()

	var coupons []Coupon
	for rows.Next() {
		var c Coupon
		rows.Scan(&c.ID, &c.Code, &c.DiscountType, &c.DiscountValue, &c.MinPurchase, &c.ValidUntil, &c.Active)
		coupons = append(coupons, c)
	}

	session, _ := store.Get(r, "session")
	data := map[string]interface{}{"user": session.Values["user"], "coupons": coupons}
	tmpl.ExecuteTemplate(w, "coupons.html", data)
}

func addCouponPost(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role != "admin" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	r.ParseForm()
	code := strings.ToUpper(r.FormValue("code"))
	discountType := r.FormValue("discount_type")
	discountValue := r.FormValue("discount_value")
	minPurchase := r.FormValue("min_purchase")
	validUntil := r.FormValue("valid_until")

	discountValueInt, _ := strconv.Atoi(discountValue)
	minPurchaseInt, _ := strconv.Atoi(minPurchase)

	db.Exec("INSERT INTO coupons(code, discount_type, discount_value, min_purchase, valid_until) VALUES($1, $2, $3, $4, $5)",
		code, discountType, discountValueInt, minPurchaseInt, validUntil)

	http.Redirect(w, r, "/admin/coupons", http.StatusSeeOther)
}

func deleteCoupon(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role != "admin" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	id := r.URL.Query().Get("id")
	db.Exec("DELETE FROM coupons WHERE id=$1", id)

	http.Redirect(w, r, "/admin/coupons", http.StatusSeeOther)
}

func applyCoupon(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	code := r.FormValue("code")

	var coupon Coupon
	err := db.QueryRow("SELECT discount_type, discount_value, min_purchase, active, valid_until FROM coupons WHERE code=$1", code).Scan(&coupon.DiscountType, &coupon.DiscountValue, &coupon.MinPurchase, &coupon.Active, &coupon.ValidUntil)

	w.Header().Set("Content-Type", "application/json")

	if err != nil || !coupon.Active {
		fmt.Fprintf(w, `{"success": false, "message": "Kupon tidak valid atau sudah expired"}`)
		return
	}

	if coupon.ValidUntil != "" {
		layout := "2006-01-02"
		validUntil, _ := time.Parse(layout, coupon.ValidUntil)
		if validUntil.Before(time.Now()) {
			fmt.Fprintf(w, `{"success": false, "message": "Kupon sudah expired"}`)
			return
		}
	}

	fmt.Fprintf(w, `{"success": true, "discount_type": "%s", "discount_value": %d, "min_purchase": %d, "message": "Kupon berlaku!"}`,
		coupon.DiscountType, coupon.DiscountValue, coupon.MinPurchase)
}

// === REVIEW FUNCTIONS ===

func addReview(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	r.ParseForm()
	productID := r.FormValue("product_id")
	rating := r.FormValue("rating")
	comment := r.FormValue("comment")

	productIDInt, _ := strconv.Atoi(productID)
	ratingInt, _ := strconv.Atoi(rating)

	if ratingInt < 1 || ratingInt > 5 {
		http.Redirect(w, r, "/product/detail?id="+productID, http.StatusSeeOther)
		return
	}

	db.Exec("INSERT INTO reviews(product_id, username, rating, comment) VALUES($1, $2, $3, $4)", productIDInt, user, ratingInt, comment)

	http.Redirect(w, r, "/product/detail?id="+productID, http.StatusSeeOther)
}

// === WALLET (SALDO) FUNCTIONS ===

// WalletTransaction struct
type WalletTransaction struct {
	ID              int
	Username        string
	Type            string
	Amount          int
	Description     string
	RelatedUsername string
	OrderID         int
	Status          string
	CreatedAt       string
}

func walletPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	role := getRoleFromSession(r)
	if role == "admin" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	// Get user balance
	var balance int
	db.QueryRow("SELECT COALESCE(balance, 0) FROM users WHERE username=$1", user).Scan(&balance)

	// Get transaction history
	rows, _ := db.Query(`
		SELECT id, type, amount, description, COALESCE(related_username,''), COALESCE(order_id,0), status, created_at 
		FROM wallet_transactions 
		WHERE username=$1 
		ORDER BY id DESC LIMIT 20`, user)
	defer rows.Close()

	var transactions []WalletTransaction
	for rows.Next() {
		var t WalletTransaction
		rows.Scan(&t.ID, &t.Type, &t.Amount, &t.Description, &t.RelatedUsername, &t.OrderID, &t.Status, &t.CreatedAt)
		transactions = append(transactions, t)
	}

	cart, _ := store.Get(r, "session")
	cartVal, _ := cart.Values["cart"].([]CartItem)
	cartCount := 0
	for _, item := range cartVal {
		cartCount += item.Qty
	}

	data := map[string]interface{}{
		"user":         user,
		"balance":      balance,
		"transactions": transactions,
		"cartCount":    cartCount,
	}
	tmpl.ExecuteTemplate(w, "wallet.html", data)
}

func walletTopup(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	r.ParseForm()
	amountStr := r.FormValue("amount")
	amount, err := strconv.Atoi(amountStr)

	if err != nil || amount <= 0 {
		http.Redirect(w, r, "/wallet?error=invalid", http.StatusSeeOther)
		return
	}

	// Create pending topup transaction (admin will approve)
	description := fmt.Sprintf("Topup saldo sebesar Rp %s", amountStr)
	db.Exec(`
		INSERT INTO wallet_transactions(username, type, amount, description, status) 
		VALUES($1, 'topup', $2, $3, 'pending')`, user, amount, description)

	http.Redirect(w, r, "/wallet?success=topup", http.StatusSeeOther)
}

func walletTransfer(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	r.ParseForm()
	username := r.FormValue("username")
	amountStr := r.FormValue("amount")
	amount, err := strconv.Atoi(amountStr)

	if username == "" || err != nil || amount <= 0 {
		http.Redirect(w, r, "/wallet?error=invalid", http.StatusSeeOther)
		return
	}

	// Check if target user exists
	var targetExists bool
	err = db.QueryRow("SELECT EXISTS(SELECT 1 FROM users WHERE username=$1)", username).Scan(&targetExists)
	if err != nil || !targetExists {
		http.Redirect(w, r, "/wallet?error=user_not_found", http.StatusSeeOther)
		return
	}

	// Check if user has enough balance
	var balance int
	db.QueryRow("SELECT COALESCE(balance, 0) FROM users WHERE username=$1", user).Scan(&balance)
	if balance < amount {
		http.Redirect(w, r, "/wallet?error=insufficient", http.StatusSeeOther)
		return
	}

	// Cannot transfer to self
	if username == user {
		http.Redirect(w, r, "/wallet?error=self_transfer", http.StatusSeeOther)
		return
	}

	// Perform transfer
	tx, err := db.Begin()
	if err != nil {
		http.Redirect(w, r, "/wallet?error=1", http.StatusSeeOther)
		return
	}

	// Deduct from sender
	tx.Exec("UPDATE users SET balance = balance - $1 WHERE username=$2", amount, user)
	// Add to receiver
	tx.Exec("UPDATE users SET balance = balance + $1 WHERE username=$2", amount, username)

	// Record transaction for sender
	description := fmt.Sprintf("Transfer saldo ke %s sebesar Rp %s", username, amountStr)
	tx.Exec(`
		INSERT INTO wallet_transactions(username, type, amount, description, related_username, status) 
		VALUES($1, 'transfer_out', $2, $3, $4, 'completed')`, user, amount, description, username)

	// Record transaction for receiver
	descriptionRec := fmt.Sprintf("Terima transfer dari %s sebesar Rp %s", user, amountStr)
	tx.Exec(`
		INSERT INTO wallet_transactions(username, type, amount, description, related_username, status) 
		VALUES($1, 'transfer_in', $2, $3, $4, 'completed')`, username, amount, descriptionRec, user)

	tx.Commit()

	http.Redirect(w, r, "/wallet?success=transfer", http.StatusSeeOther)
}

func adminWalletPage(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role != "admin" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// Get all pending topup transactions
	rows, _ := db.Query(`
		SELECT id, username, amount, description, created_at 
		FROM wallet_transactions 
		WHERE type='topup' AND status='pending'
		ORDER BY id DESC`)
	defer rows.Close()

	var pendingTopups []WalletTransaction
	for rows.Next() {
		var t WalletTransaction
		rows.Scan(&t.ID, &t.Username, &t.Amount, &t.Description, &t.CreatedAt)
		pendingTopups = append(pendingTopups, t)
	}

	// Get all users with balance
	userRows, _ := db.Query("SELECT username, balance FROM users WHERE balance > 0 ORDER BY balance DESC")
	defer userRows.Close()

	type UserBalance struct {
		Username string
		Balance  int
	}
	var userBalances []UserBalance
	for userRows.Next() {
		var ub UserBalance
		userRows.Scan(&ub.Username, &ub.Balance)
		userBalances = append(userBalances, ub)
	}

	session, _ := store.Get(r, "session")
	data := map[string]interface{}{
		"user":          session.Values["user"],
		"pendingTopups": pendingTopups,
		"userBalances":  userBalances,
	}
	tmpl.ExecuteTemplate(w, "admin_wallet.html", data)
}

func approveTopup(w http.ResponseWriter, r *http.Request) {
	role := getRoleFromSession(r)
	if role != "admin" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	id := r.URL.Query().Get("id")
	action := r.URL.Query().Get("action")

	if id == "" {
		http.Redirect(w, r, "/admin/wallet", http.StatusSeeOther)
		return
	}

	var username string
	var amount int
	err := db.QueryRow("SELECT username, amount FROM wallet_transactions WHERE id=$1 AND type='topup' AND status='pending'", id).Scan(&username, &amount)
	if err != nil {
		http.Redirect(w, r, "/admin/wallet", http.StatusSeeOther)
		return
	}

	if action == "approve" {
		// Add balance to user
		db.Exec("UPDATE users SET balance = balance + $1 WHERE username=$2", amount, username)
		// Update transaction status
		db.Exec("UPDATE wallet_transactions SET status='completed' WHERE id=$1", id)
	} else if action == "reject" {
		// Update transaction status
		db.Exec("UPDATE wallet_transactions SET status='rejected' WHERE id=$1", id)
	}

	http.Redirect(w, r, "/admin/wallet", http.StatusSeeOther)
}
