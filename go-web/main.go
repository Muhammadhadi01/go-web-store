package main

import (
	"database/sql"
	"encoding/gob"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	_ "github.com/lib/pq"
)

var (
	store *sessions.CookieStore
	db    *sql.DB
	tmpl  *template.Template
)

// Product struct with new fields
type Product struct {
	ID          int
	Name        string
	Price       int
	Image       string
	Images      string
	Description string
	Category    string
	Stock       int
}

// CartItem struct for shopping cart
type CartItem struct {
	ID       int
	Name     string
	Price    int
	Image    string
	Qty      int
	Subtotal int
}

func init() {
	// Register CartItem type with gob encoding for session storage
	gob.Register(CartItem{})
	gob.Register([]CartItem{})
}

// getDBConnectionString returns database connection string from environment or default
func getDBConnectionString() string {
	// Check for DATABASE_URL environment variable (for Render/Cloud deployment)
	if dbURL := os.Getenv("DATABASE_URL"); dbURL != "" {
		return dbURL
	}
	// Default local connection
	return "user=postgres password=1234 dbname=go_web sslmode=disable"
}

func main() {
	// Get database connection string from environment or use default (local)
	connStr := getDBConnectionString()
	var err error
	db, err = sql.Open("postgres", connStr)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	// Test connection
	if err := db.Ping(); err != nil {
		log.Fatal("Cannot connect to database:", err)
	}
	fmt.Println("DB CONNECTED")

	// Initialize session
	// Initialize session
	store = sessions.NewCookieStore([]byte("secret-key-change-this"))
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   86400 * 7, // 7 days
		HttpOnly: true,
		Secure:   false, // Set true jika sudah HTTPS
		SameSite: http.SameSiteLaxMode,
	}

	// Initialize templates
	tmpl = loadTemplates()

	// Create tables if not exist
	createTables()

	// Router
	r := mux.NewRouter()

	// Static files
	r.PathPrefix("/uploads/").Handler(http.StripPrefix("/uploads/", http.FileServer(http.Dir("./uploads"))))

	// Routes
	r.HandleFunc("/", homePage)
	r.HandleFunc("/login", loginPage).Methods("GET")
	r.HandleFunc("/login", login).Methods("POST")
	r.HandleFunc("/register", registerPage).Methods("GET")
	r.HandleFunc("/register", registerPost).Methods("POST")
	r.HandleFunc("/logout", logout)
	r.HandleFunc("/about", aboutPage)
	r.HandleFunc("/contact", contactPage).Methods("GET")
	r.HandleFunc("/contact", contactPost).Methods("POST")
	r.HandleFunc("/search", searchPage)
	r.HandleFunc("/profile", profilePage)

	// Shop
	r.HandleFunc("/shop", shopPage)
	r.HandleFunc("/product/detail", productDetailPage)

	// Cart
	r.HandleFunc("/cart", cartPage)
	r.HandleFunc("/cart/add", cartAdd)
	r.HandleFunc("/cart/delete", cartDelete)

	// Checkout
	r.HandleFunc("/checkout", checkoutPage).Methods("GET")
	r.HandleFunc("/checkout", checkoutPost).Methods("POST")

	r.HandleFunc("/checkout/success", checkoutSuccess)

	// Orders
	r.HandleFunc("/orders", ordersPage)
	r.HandleFunc("/orders/detail", orderDetailPage)
	r.HandleFunc("/pay", payOrder)
	r.HandleFunc("/upload-proof", uploadProof).Methods("POST")

	// Wishlist
	r.HandleFunc("/wishlist", wishlistPage)
	r.HandleFunc("/wishlist/add", addToWishlist)
	r.HandleFunc("/wishlist/remove", removeFromWishlist)

	// Reviews
	r.HandleFunc("/product/review", addReview).Methods("POST")

	// Apply Coupon
	r.HandleFunc("/apply-coupon", applyCoupon).Methods("POST")

	// Admin routes
	r.HandleFunc("/dashboard", dashboard)
	r.HandleFunc("/admin/products/add", addProductPage).Methods("GET")
	r.HandleFunc("/admin/products/add", addProductPost).Methods("POST")
	r.HandleFunc("/admin/products/delete", deleteProduct)
	r.HandleFunc("/admin/products/edit", editProductPage).Methods("GET")
	r.HandleFunc("/admin/products/edit", editProductPost).Methods("POST")
	r.HandleFunc("/admin/orders", adminOrdersPage)
	r.HandleFunc("/admin/orders/detail", adminOrderDetailPage)
	r.HandleFunc("/admin/orders/update", updateOrderStatus)
	r.HandleFunc("/admin/orders/delete", deleteOrder)
	r.HandleFunc("/admin/messages", messagesPage)

	// Coupons (Admin)
	r.HandleFunc("/admin/coupons", couponsPage)
	r.HandleFunc("/admin/coupons/add", addCouponPost).Methods("POST")
	r.HandleFunc("/admin/coupons/delete", deleteCoupon)

	// Wallet (Saldo)
	r.HandleFunc("/wallet", walletPage)
	r.HandleFunc("/wallet/topup", walletTopup).Methods("POST")
	r.HandleFunc("/wallet/transfer", walletTransfer).Methods("POST")

	// Admin wallet management
	r.HandleFunc("/admin/wallet", adminWalletPage)
	r.HandleFunc("/admin/wallet/approve", approveTopup)

	fmt.Println("RUNNING : http://0.0.0.0:9000")
	log.Fatal(http.ListenAndServe(":9000", r))

}

func createTables() {
	// Users table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS users (
			id SERIAL PRIMARY KEY,
			username VARCHAR(100) UNIQUE NOT NULL,
			password VARCHAR(255) NOT NULL,
			role VARCHAR(20) DEFAULT 'user',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Orders table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS orders (
			id SERIAL PRIMARY KEY,
			username VARCHAR(100) NOT NULL,
			fullname VARCHAR(255),
			address TEXT,
			phone VARCHAR(50),
			total INTEGER NOT NULL,
			status VARCHAR(50) DEFAULT 'pending',
			payment_proof VARCHAR(255),
			tracking_number VARCHAR(100),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Order items table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS order_items (
			id SERIAL PRIMARY KEY,
			order_id INTEGER REFERENCES orders(id) ON DELETE CASCADE,
			product_id INTEGER,
			product_name VARCHAR(255),
			price INTEGER,
			qty INTEGER,
			subtotal INTEGER,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Messages table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS messages (
			id SERIAL PRIMARY KEY,
			name VARCHAR(100) NOT NULL,
			email VARCHAR(100) NOT NULL,
			message TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Categories table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS categories (
			id SERIAL PRIMARY KEY,
			name VARCHAR(100) NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Products table with new fields
	db.Exec(`
		CREATE TABLE IF NOT EXISTS products (
			id SERIAL PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			price INTEGER NOT NULL,
			image VARCHAR(255),
			images JSONB DEFAULT '[]',
			description TEXT,
			category VARCHAR(100) DEFAULT 'General',
			stock INTEGER DEFAULT 0,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Reviews table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS reviews (
			id SERIAL PRIMARY KEY,
			product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,
			username VARCHAR(100) NOT NULL,
			rating INTEGER CHECK (rating >= 1 AND rating <= 5),
			comment TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Wishlist table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS wishlist (
			id SERIAL PRIMARY KEY,
			user_id VARCHAR(100) NOT NULL,
			product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(user_id, product_id)
		)
	`)

	// Coupons table
	db.Exec(`
		CREATE TABLE IF NOT EXISTS coupons (
			id SERIAL PRIMARY KEY,
			code VARCHAR(50) UNIQUE NOT NULL,
			discount_type VARCHAR(20) NOT NULL,
			discount_value INTEGER NOT NULL,
			min_purchase INTEGER DEFAULT 0,
			valid_until DATE,
			active BOOLEAN DEFAULT true,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Add tracking_number column to orders if not exists
	db.Exec(`
		ALTER TABLE orders ADD COLUMN IF NOT EXISTS tracking_number VARCHAR(100)
	`)

	// Add balance column to users if not exists
	db.Exec(`
		ALTER TABLE users ADD COLUMN IF NOT EXISTS balance INTEGER DEFAULT 0
	`)

	// Add payment_method column to orders if not exists
	db.Exec(`
		ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_method VARCHAR(50) DEFAULT 'transfer'
	`)

	// Create wallet_transactions table if not exists
	db.Exec(`
		CREATE TABLE IF NOT EXISTS wallet_transactions (
			id SERIAL PRIMARY KEY,
			username VARCHAR(100) NOT NULL,
			type VARCHAR(20) NOT NULL,
			amount INTEGER NOT NULL,
			description TEXT,
			related_username VARCHAR(100),
			order_id INTEGER,
			status VARCHAR(20) DEFAULT 'completed',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)
	`)

	// Insert default categories if empty
	var count int
	db.QueryRow("SELECT COUNT(*) FROM categories").Scan(&count)
	if count == 0 {
		db.Exec("INSERT INTO categories(name) VALUES ('Electronics')")
		db.Exec("INSERT INTO categories(name) VALUES ('Clothing')")
		db.Exec("INSERT INTO categories(name) VALUES ('Food & Beverages')")
		db.Exec("INSERT INTO categories(name) VALUES ('Books')")
		db.Exec("INSERT INTO categories(name) VALUES ('Sports')")
		db.Exec("INSERT INTO categories(name) VALUES ('Home & Garden')")
	}

	fmt.Println("Database tables created/verified successfully!")
}
