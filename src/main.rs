//! SSH Manager TUI Application
//! A professional terminal-based SSH client with host management capabilities

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};

use base64::{engine::general_purpose, Engine};

use chrono::{DateTime, Local, Utc};

use clap::Parser;

use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};

use fuzzy_matcher::{skim::SkimMatcherV2, FuzzyMatcher};

use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, List, ListItem, ListState,
        Paragraph, Row, Table, Wrap,
    },
    Frame, Terminal,
};

use serde::{Deserialize, Serialize};

use sqlx::{sqlite::SqlitePoolOptions, FromRow, SqlitePool};

use std::{
    fs,
    io,
    path::Path,
    process::Command,
    sync::Arc,
    time::Duration,
};

use tracing::{error, info};

use tracing_subscriber::EnvFilter;

// ==================== CLI Arguments ====================

#[derive(Parser, Debug)]
#[command(name = "sx", author, version, about = "Modern SSH Manager for the Terminal", long_about = None)]
struct Args {
    /// Host alias to connect to directly
    #[arg(short, long)]
    connect: Option<String>,

    /// Enable debug logging
    #[arg(short, long)]
    debug: bool,
}

// ==================== Data Models ====================

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
struct Host {
    id: i64,
    alias: String,
    hostname: String,
    ip_address: String,
    username: String,
    password_encrypted: Option<String>,
    private_key_path: Option<String>,
    port: i32,
    notes: String,
    tags: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct HostWithStatus {
    host: Host,
    status: ConnectionStatus,
}

#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
enum ConnectionStatus {
    Online,
    Offline,
    Unknown,
}

impl Host {
    #[allow(dead_code)]
    fn display_status(&self) -> ConnectionStatus {
        // In a real implementation, you might want to actually ping the host
        // For now, we'll return Unknown
        ConnectionStatus::Unknown
    }
}

// ==================== Encryption Service ====================

struct EncryptionService {
    cipher: Aes256Gcm,
}

impl EncryptionService {
    fn new(master_key: &[u8; 32]) -> Self {
        let key = Key::<Aes256Gcm>::from_slice(master_key);
        let cipher = Aes256Gcm::new(key);
        Self { cipher }
    }

    #[allow(dead_code)]
    fn encrypt(&self, plaintext: &str) -> Result<String, String> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .map_err(|e| format!("Encryption failed: {}", e))?;
        
        let mut result = nonce.to_vec();
        result.extend(ciphertext);
        Ok(general_purpose::STANDARD.encode(result))
    }

    #[allow(dead_code)]
    fn decrypt(&self, encrypted: &str) -> Result<String, String> {
        let data = general_purpose::STANDARD.decode(encrypted).map_err(|e| format!("Base64 decode failed: {}", e))?;
        if data.len() < 12 {
            return Err("Invalid encrypted data".to_string());
        }
        
        let nonce = Nonce::from_slice(&data[0..12]);
        let ciphertext = &data[12..];
        
        let plaintext = self
            .cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| format!("Decryption failed: {}", e))?;
        
        String::from_utf8(plaintext).map_err(|e| format!("UTF8 conversion failed: {}", e))
    }
}

// ==================== Database Service ====================

struct DatabaseService {
    pool: SqlitePool,
    encryption: Arc<EncryptionService>,
}

impl DatabaseService {
    async fn new(encryption: Arc<EncryptionService>) -> Result<Self, sqlx::Error> {

        // get home directory safely
        let home = std::env::var("HOME").expect("HOME directory not found");

        // create ~/.ss directory
        let data_dir = format!("{}/.ss", home);
        fs::create_dir_all(&data_dir).expect("failed to create ~/.ss directory");

        // database file path
        let db_path = format!("{}/ssh_manager.db", data_dir);

        // IMPORTANT: correct SQLite connection format
        let db_url = format!("sqlite://{}", db_path);

        println!("Using database: {}", db_url); // debug line

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect(&db_url)
            .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alias TEXT NOT NULL UNIQUE,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                username TEXT NOT NULL,
                password_encrypted TEXT,
                private_key_path TEXT,
                port INTEGER DEFAULT 22,
                notes TEXT,
                tags TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            "#
        )
        .execute(&pool)
        .await?;

        Ok(Self { pool, encryption })
    }

    async fn get_all_hosts(&self) -> Result<Vec<Host>, sqlx::Error> {
        let hosts = sqlx::query_as::<_, Host>("SELECT * FROM hosts ORDER BY alias")
            .fetch_all(&self.pool)
            .await?;
        Ok(hosts)
    }

    async fn get_host(&self, id: i64) -> Result<Option<Host>, sqlx::Error> {
        let host = sqlx::query_as::<_, Host>("SELECT * FROM hosts WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(host)
    }

    async fn create_host(&self, host: &Host) -> Result<i64, sqlx::Error> {
        let password_encrypted = if let Some(password) = &host.password_encrypted {
            Some(self.encryption.encrypt(password).map_err(|_| sqlx::Error::RowNotFound)?)
        } else {
            None
        };

        let result = sqlx::query(
            r#"
            INSERT INTO hosts (alias, hostname, ip_address, username, password_encrypted, private_key_path, port, notes, tags, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&host.alias)
        .bind(&host.hostname)
        .bind(&host.ip_address)
        .bind(&host.username)
        .bind(password_encrypted)
        .bind(&host.private_key_path)
        .bind(host.port)
        .bind(&host.notes)
        .bind(&host.tags)
        .bind(host.created_at)
        .bind(host.updated_at)
        .execute(&self.pool)
        .await?;
        
        Ok(result.last_insert_rowid())
    }

    async fn update_host(&self, host: &Host) -> Result<(), sqlx::Error> {
        let password_encrypted = if let Some(password) = &host.password_encrypted {
            Some(self.encryption.encrypt(password).unwrap_or_default())
        } else {
            None
        };

        sqlx::query(
            r#"
            UPDATE hosts 
            SET alias = ?, hostname = ?, ip_address = ?, username = ?, password_encrypted = ?, private_key_path = ?, port = ?, notes = ?, tags = ?, updated_at = ?
            WHERE id = ?
            "#,
        )
        .bind(&host.alias)
        .bind(&host.hostname)
        .bind(&host.ip_address)
        .bind(&host.username)
        .bind(password_encrypted)
        .bind(&host.private_key_path)
        .bind(host.port)
        .bind(&host.notes)
        .bind(&host.tags)
        .bind(Utc::now())
        .bind(host.id)
        .execute(&self.pool)
        .await?;
        
        Ok(())
    }

    async fn delete_host(&self, id: i64) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM hosts WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    #[allow(dead_code)]
    async fn search_hosts(&self, query: &str) -> Result<Vec<Host>, sqlx::Error> {
        let pattern = format!("%{}%", query);
        let hosts = sqlx::query_as::<_, Host>(
            r#"
            SELECT * FROM hosts 
            WHERE alias LIKE ? OR hostname LIKE ? OR ip_address LIKE ? OR username LIKE ? OR tags LIKE ?
            ORDER BY alias
            "#,
        )
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .fetch_all(&self.pool)
        .await?;
        Ok(hosts)
    }
}

// ==================== UI State ====================

enum InputMode {
    Normal,
    Searching,
    Adding,
    Editing,
    Deleting,
    Notes,
    TagFilter,
}

#[derive(Clone)]
enum ModalType {
    AddEdit {
        is_edit: bool,
        host: Host,
        field_index: usize,
    },
    DeleteConfirm {
        host_id: i64,
        host_alias: String,
    },
    Notes {
        host_id: i64,
        notes: String,
    },
    #[allow(dead_code)]
    TagFilter {
        current_filter: String,
    },
}

struct App {
    hosts: Vec<HostWithStatus>,
    filtered_hosts: Vec<HostWithStatus>,
    selected_index: usize,
    db: Arc<DatabaseService>,
    input_mode: InputMode,
    modal: Option<ModalType>,
    search_query: String,
    tag_filter: String,
    matcher: SkimMatcherV2,
    should_quit: bool,
    status_message: Option<(String, Duration)>,
    password_visible: bool,
}

impl App {
    fn new(db: Arc<DatabaseService>) -> Self {
        Self {
            hosts: Vec::new(),
            filtered_hosts: Vec::new(),
            selected_index: 0,
            db,
            input_mode: InputMode::Normal,
            modal: None,
            search_query: String::new(),
            tag_filter: String::new(),
            matcher: SkimMatcherV2::default(),
            should_quit: false,
            status_message: None,
            password_visible: false,
        }
    }

    async fn load_hosts(&mut self) {
        match self.db.get_all_hosts().await {
            Ok(hosts) => {
                self.hosts = hosts
                    .into_iter()
                    .map(|h| HostWithStatus {
                        host: h,
                        status: ConnectionStatus::Unknown,
                    })
                    .collect();
                self.apply_filters();
            }
            Err(e) => {
                self.set_status_message(format!("Failed to load hosts: {}", e), Duration::from_secs(3));
            }
        }
    }

    fn apply_filters(&mut self) {
        self.filtered_hosts = self.hosts
            .iter()
            .filter(|h| {
                if self.tag_filter.is_empty() {
                    true
                } else {
                    h.host.tags.contains(&self.tag_filter)
                }
            })
            .filter(|h| {
                if self.search_query.is_empty() {
                    true
                } else {
                    let search_str = format!(
                        "{} {} {} {} {}",
                        h.host.alias,
                        h.host.hostname,
                        h.host.ip_address,
                        h.host.username,
                        h.host.tags
                    );
                    self.matcher.fuzzy_match(&search_str, &self.search_query).is_some()
                }
            })
            .cloned()
            .collect();
        
        if self.selected_index >= self.filtered_hosts.len() {
            self.selected_index = self.filtered_hosts.len().saturating_sub(1);
        }
    }

    fn set_status_message(&mut self, message: String, duration: Duration) {
        self.status_message = Some((message, duration));
    }

    async fn connect_to_host(&self, host: &Host) {
        // Check if we need password authentication
        let use_password = host.password_encrypted.is_some();
        
        // Build the SSH command
        let mut cmd = if use_password {
            // Check if sshpass is available
            let sshpass_check = Command::new("which")
                .arg("sshpass")
                .output();
                
            match sshpass_check {
                Ok(output) if output.status.success() => {
                    // sshpass is installed
                    let password = match self.db.encryption.decrypt(host.password_encrypted.as_ref().unwrap()) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("Failed to decrypt password for host '{}': {}", host.alias, e);
                            eprintln!("Try editing the host and re-entering the password.");
                            // Wait for user to read the message if possible
                            std::thread::sleep(std::time::Duration::from_secs(3));
                            return;
                        }
                    };
                    let mut cmd = Command::new("sshpass");
                    cmd.arg("-p").arg(password);
                    cmd.arg("ssh");
                    cmd
                }
                _ => {
                    // sshpass not installed - show error
                    eprintln!("Password authentication requires 'sshpass' to be installed");
                    eprintln!("Install it with: brew install hudochenkov/sshpass/sshpass (Mac) or apt-get install sshpass (Linux)");
                    return;
                }
            }
        } else {
            Command::new("ssh")
        };
        
        // Build the connection string
        let connection_string = if !host.username.is_empty() {
            format!("{}@{}", host.username, host.ip_address)
        } else {
            host.ip_address.clone()
        };
        
        cmd.arg(connection_string);
        
        if host.port != 22 {
            cmd.arg("-p").arg(host.port.to_string());
        }
        
        if let Some(key_path) = &host.private_key_path {
            if Path::new(key_path).exists() {
                cmd.arg("-i").arg(key_path);
            } else {
                eprintln!("Warning: SSH key not found at {}", key_path);
            }
        }
        
        // Add verbose flag for debugging if needed
        // cmd.arg("-v");
        
        println!("Executing: {:?}", cmd); // Debug output
        
        // Execute the command
        match cmd.status() {
            Ok(status) => {
                if !status.success() {
                    eprintln!("SSH connection failed with exit code: {:?}", status.code());
                }
            }
            Err(e) => {
                eprintln!("Failed to execute ssh command: {}", e);
                eprintln!("Make sure SSH is installed on your system");
            }
        }
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();

    let mut stdout = std::io::stdout();

    let _ = execute!(
        stdout,
        LeaveAlternateScreen,
        DisableMouseCapture
    );
}

// ==================== UI Rendering ====================

fn render_app(f: &mut Frame, app: &mut App){
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(3),  // Search bar
            Constraint::Min(1),      // Main content
            Constraint::Length(3),  // Help bar
        ])
        .split(f.size());

    render_search_bar(f, app, chunks[0]);
    render_main_content(f, app, chunks[1]);
    render_help_bar(f, app, chunks[2]);

    if let Some(modal) = app.modal.clone() {
        render_modal(f, app, &modal);
    }

    if let Some((message, _)) = &app.status_message {
        render_status_message(f, message);
    }
}

fn render_search_bar(f: &mut Frame, app: &App, area: Rect) {
    let search_text = match app.input_mode {
        InputMode::Searching => format!("🔍 Search: {}█", app.search_query),
        InputMode::TagFilter => format!("🏷️  Filter by tag: {}█", app.tag_filter),
        _ => {
            if !app.search_query.is_empty() {
                format!("🔍 Search: {} ({} results)", app.search_query, app.filtered_hosts.len())
            } else if !app.tag_filter.is_empty() {
                format!("🏷️  Tag: {} ({} results)", app.tag_filter, app.filtered_hosts.len())
            } else {
                format!("📋 All hosts ({} total)", app.hosts.len())
            }
        }
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" Search & Filter ");
    
    let paragraph = Paragraph::new(search_text)
        .block(block)
        .style(Style::default().fg(Color::Cyan));
    
    f.render_widget(paragraph, area);
}

fn render_main_content(f: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(area);

    render_host_list(f, app, chunks[0]);
    render_host_details(f, app, chunks[1]);
}

fn render_host_list(f: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app.filtered_hosts
        .iter()
        .enumerate()
        .map(|(_i, host)| {
            let status_symbol = match host.status {
                ConnectionStatus::Online => "●",
                ConnectionStatus::Offline => "○",
                ConnectionStatus::Unknown => "◌",
            };
            
            let status_color = match host.status {
                ConnectionStatus::Online => Color::Green,
                ConnectionStatus::Offline => Color::Red,
                ConnectionStatus::Unknown => Color::Gray,
            };
            
            let content = vec![
                Line::from(vec![
                    Span::styled(status_symbol, Style::default().fg(status_color)),
                    Span::raw(" "),
                    Span::styled(&host.host.alias, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(vec![
                    Span::raw("  "),
                    Span::styled(&host.host.hostname, Style::default().fg(Color::Blue)),
                ]),
            ];
            
            ListItem::new(content)
        })
        .collect();

    let selected_style = Style::default()
        .bg(Color::DarkGray)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);

    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" Hosts "))
        .highlight_style(selected_style)
        .highlight_symbol("> ");

    let mut state = ListState::default();
    if !app.filtered_hosts.is_empty() {
        state.select(Some(app.selected_index));
    }
    
    f.render_stateful_widget(list, area, &mut state);
}

fn render_host_details(f: &mut Frame, app: &App, area: Rect) {
    if app.filtered_hosts.is_empty() {
        let block = Block::default()
            .borders(Borders::ALL)
            .title(" Host Details ");
        
        let paragraph = Paragraph::new("No host selected")
            .block(block)
            .alignment(Alignment::Center);
        
        f.render_widget(paragraph, area);
        return;
    }

    let host = &app.filtered_hosts[app.selected_index].host;
    
    let mut details = vec![
        Line::from(vec![
            Span::styled("Alias: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(&host.alias),
        ]),
        Line::from(vec![
            Span::styled("Hostname: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(&host.hostname),
        ]),
        Line::from(vec![
            Span::styled("IP Address: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(&host.ip_address),
        ]),
        Line::from(vec![
            Span::styled("Username: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(&host.username),
        ]),
        Line::from(vec![
            Span::styled("Port: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(host.port.to_string()),
        ]),
        Line::from(vec![
            Span::styled("Tags: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(&host.tags),
        ]),
        Line::from(vec![
            Span::styled("Password: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(if let Some(encrypted) = &host.password_encrypted {
                app.db.encryption.decrypt(encrypted).unwrap_or_else(|_| "Error decrypting".to_string())
            } else {
                "None".to_string()
            }),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Notes: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        ]),
    ];

    // Handle multiline notes
    for line in host.notes.lines() {
        details.push(Line::from(line));
    }

    details.extend(vec![
        Line::from(""),
        Line::from(vec![
            Span::styled("Created: ", Style::default().fg(Color::Green)),
            Span::raw(host.created_at.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()),
        ]),
        Line::from(vec![
            Span::styled("Updated: ", Style::default().fg(Color::Green)),
            Span::raw(host.updated_at.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()),
        ]),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Host Details ");
    
    let paragraph = Paragraph::new(details)
        .block(block)
        .wrap(Wrap { trim: true });
    
    f.render_widget(paragraph, area);
}

fn render_help_bar(f: &mut Frame, app: &App, area: Rect) {
    let help_text = match app.input_mode {
        InputMode::Normal => vec![
            " Enter: Connect ",
            " a: Add ",
            " e: Edit ",
            " d: Delete ",
            " n: Notes ",
            " /: Search ",
            " t: Tag Filter ",
            " q: Quit ",
        ],
        InputMode::Searching => vec![
            " Type to search ",
            " Esc: Cancel ",
            " Enter: Apply ",
        ],
        InputMode::TagFilter => vec![
            " Type tag to filter ",
            " Esc: Clear ",
            " Enter: Apply ",
        ],
        InputMode::Adding | InputMode::Editing => vec![
            " Tab: Next ",
            " Ent: Save ",
            " Esc: Cancel ",
            " ^u: Clear ",
            " ^p: Visibility ",
        ],
        InputMode::Deleting => vec![
            " y: Confirm delete ",
            " n: Cancel ",
        ],
        InputMode::Notes => vec![
            " Type notes ",
            " Esc: Save and exit ",
        ],
    };

    let spans: Vec<Span> = help_text
        .iter()
        .flat_map(|&text| {
            vec![
                Span::styled(text, Style::default().fg(Color::Cyan)),
                Span::raw("│"),
            ]
        })
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" Keybindings ");
    
    let paragraph = Paragraph::new(Line::from(spans))
        .block(block)
        .alignment(Alignment::Center);
    
    f.render_widget(paragraph, area);
}

fn render_modal(f: &mut Frame, app: &mut App, modal: &ModalType) {
    let size = f.size();
    let area = centered_rect(60, 60, size);
    
    f.render_widget(Clear, area);
    
    match modal {
        ModalType::AddEdit { is_edit, host, field_index } => {
            render_add_edit_modal(f, app, *is_edit, host, *field_index, area);
        }
        ModalType::DeleteConfirm { host_id: _, host_alias } => {
            render_delete_modal(f, host_alias, area);
        }
        ModalType::Notes { host_id: _, notes } => {
            render_notes_modal(f, notes, area);
        }
        ModalType::TagFilter { current_filter } => {
            render_tag_filter_modal(f, current_filter, area);
        }
    }
}

fn render_add_edit_modal(f: &mut Frame, app: &App, is_edit: bool, host: &Host, field_index: usize, area: Rect) {
    let title = if is_edit { " Edit Host " } else { " Add New Host " };
    let raw_password = host.password_encrypted.as_deref().unwrap_or("");
    let display_password = if app.password_visible || field_index == 4 {
        raw_password.to_string()
    } else {
        "*".repeat(raw_password.len())
    };
    let key_path = host.private_key_path.as_deref().unwrap_or("");
    let port_str = host.port.to_string();

    let fields = vec![
        ("Alias:", host.alias.as_str()),
        ("Hostname:", host.hostname.as_str()),
        ("IP Address:", host.ip_address.as_str()),
        ("Username:", host.username.as_str()),
        ("Password:", display_password.as_str()),
        ("Private Key Path:", key_path),
        ("Port:", port_str.as_str()),
        ("Tags:", host.tags.as_str()),
    ];
    
    let mut rows = Vec::new();
    for (i, (label, value)) in fields.iter().enumerate() {
        let style = if i == field_index {
            Style::default().fg(Color::Yellow).bg(Color::DarkGray)
        } else {
            Style::default()
        };
        
        // Show cursor in the active field
        let display_value = if i == field_index {
            format!("{}█", value)
        } else {
            value.to_string()
        };

        rows.push(Row::new(vec![
            Cell::from(Span::styled(*label, style)),
            Cell::from(Span::styled(display_value, style)),
        ]));
    }
    
    let table = Table::new(rows)
    .widths(&[
        Constraint::Length(15),
        Constraint::Length(40),
    ])
    .block(Block::default().borders(Borders::ALL).title(title));
    
    f.render_widget(table, area);
}

fn render_delete_modal(f: &mut Frame, host_alias: &str, area: Rect) {
    let text = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("Are you sure you want to delete '{}'?", host_alias),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled("Press 'y' to confirm, 'n' to cancel", Style::default().fg(Color::Gray))),
    ];
    
    let paragraph = Paragraph::new(text)
        .block(Block::default().borders(Borders::ALL).title(" Confirm Delete "))
        .alignment(Alignment::Center);
    
    f.render_widget(paragraph, area);
}

fn render_notes_modal(f: &mut Frame, notes: &str, area: Rect) {
    let block = Block::default().borders(Borders::ALL).title(" Edit Notes ");
    let paragraph = Paragraph::new(format!("{}█", notes))
        .block(block)
        .wrap(Wrap { trim: true });
    
    f.render_widget(paragraph, area);
}

fn render_tag_filter_modal(f: &mut Frame, filter: &str, area: Rect) {
    let text = vec![
        Line::from(""),
        Line::from(Span::styled("Enter tag to filter by:", Style::default().fg(Color::Cyan))),
        Line::from(""),
        Line::from(Span::raw(format!("> {}", filter))),
    ];
    
    let paragraph = Paragraph::new(text)
        .block(Block::default().borders(Borders::ALL).title(" Filter by Tag "))
        .alignment(Alignment::Center);
    
    f.render_widget(paragraph, area);
}

fn render_status_message(f: &mut Frame, message: &str) {
    let size = f.size();
    let area = Rect {
        x: size.width / 4,
        y: size.height - 2,
        width: size.width / 2,
        height: 1,
    };
    
    let paragraph = Paragraph::new(message)
        .style(Style::default().fg(Color::Yellow).bg(Color::Black))
        .alignment(Alignment::Center);
    
    f.render_widget(paragraph, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

// ==================== Event Handling ====================

async fn handle_event(app: &mut App) -> io::Result<()> {
    if event::poll(Duration::from_millis(100))? {
        if let Event::Key(key) = event::read()? {
            match app.input_mode {
                InputMode::Normal => handle_normal_mode(app, key).await,
                InputMode::Searching => handle_search_mode(app, key).await,
                InputMode::TagFilter => handle_tag_filter_mode(app, key).await,
                InputMode::Adding | InputMode::Editing => handle_add_edit_mode(app, key).await,
                InputMode::Deleting => handle_delete_mode(app, key).await,
                InputMode::Notes => handle_notes_mode(app, key).await,
            }
        }
    }
    Ok(())
}

async fn handle_normal_mode(app: &mut App, key: event::KeyEvent) {
    match key.code {
        KeyCode::Char('q') => {
            app.should_quit = true;
        }
        KeyCode::Char('a') => {
            // Add new host
            let new_host = Host {
                id: 0,
                alias: String::new(),
                hostname: String::new(),
                ip_address: String::new(),
                username: whoami::username(),
                password_encrypted: None,
                private_key_path: None,
                port: 22,
                notes: String::new(),
                tags: String::new(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            app.modal = Some(ModalType::AddEdit {
                is_edit: false,
                host: new_host,
                field_index: 0,
            });
            app.input_mode = InputMode::Adding;
        }
        KeyCode::Char('e') => {
            if !app.filtered_hosts.is_empty() {
                let mut host = app.filtered_hosts[app.selected_index].host.clone();
                
                // Decrypt password for editing if it exists
                // Try to decrypt indefinitely to handle potential multi-encryption layers
                if let Some(encrypted) = &host.password_encrypted {
                    let mut current = encrypted.clone();
                    while let Ok(decrypted) = app.db.encryption.decrypt(&current) {
                        current = decrypted;
                        // Avoid infinite loop if somehow decryption returns the same string
                        if current == *encrypted { break; } 
                    }
                    host.password_encrypted = Some(current);
                }

                app.modal = Some(ModalType::AddEdit {
                    is_edit: true,
                    host,
                    field_index: 0,
                });
                app.input_mode = InputMode::Editing;
            }
        }
        KeyCode::Char('d') => {
            if !app.filtered_hosts.is_empty() {
                let host = &app.filtered_hosts[app.selected_index].host;
                app.modal = Some(ModalType::DeleteConfirm {
                    host_id: host.id,
                    host_alias: host.alias.clone(),
                });
                app.input_mode = InputMode::Deleting;
            }
        }
        KeyCode::Char('n') => {
            if !app.filtered_hosts.is_empty() {
                let host = &app.filtered_hosts[app.selected_index].host;
                app.modal = Some(ModalType::Notes {
                    host_id: host.id,
                    notes: host.notes.clone(),
                });
                app.input_mode = InputMode::Notes;
            }
        }
        KeyCode::Char('/') => {
            app.input_mode = InputMode::Searching;
            app.search_query.clear();
        }
        KeyCode::Char('t') => {
            app.input_mode = InputMode::TagFilter;
            app.tag_filter.clear();
        }
        KeyCode::Enter => {
            if !app.filtered_hosts.is_empty() {

                let host = app.filtered_hosts[app.selected_index].host.clone();

                restore_terminal();

                app.connect_to_host(&host).await;

                std::process::exit(0);
            }
        }
        KeyCode::Up => {
            if app.selected_index > 0 {
                app.selected_index -= 1;
            }
        }
        KeyCode::Down => {
            if app.selected_index < app.filtered_hosts.len().saturating_sub(1) {
                app.selected_index += 1;
            }
        }
        KeyCode::PageUp => {
            app.selected_index = app.selected_index.saturating_sub(10);
        }
        KeyCode::PageDown => {
            if !app.filtered_hosts.is_empty() {
                app.selected_index =
                    (app.selected_index + 10).min(app.filtered_hosts.len() - 1);
            }
        }
        KeyCode::Home => {
            app.selected_index = 0;
        }
        KeyCode::End => {
            app.selected_index = app.filtered_hosts.len().saturating_sub(1);
        }
        _ => {}
    }
}

async fn handle_search_mode(app: &mut App, key: event::KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            app.input_mode = InputMode::Normal;
            app.search_query.clear();
            app.apply_filters();
        }
        KeyCode::Enter => {
            app.input_mode = InputMode::Normal;
            app.apply_filters();
        }
        KeyCode::Backspace => {
            app.search_query.pop();
            app.apply_filters();
        }
        KeyCode::Char(c) => {
            app.search_query.push(c);
            app.apply_filters();
        }
        _ => {}
    }
}

async fn handle_tag_filter_mode(app: &mut App, key: event::KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            app.input_mode = InputMode::Normal;
            app.tag_filter.clear();
            app.apply_filters();
        }
        KeyCode::Enter => {
            app.input_mode = InputMode::Normal;
            app.apply_filters();
        }
        KeyCode::Backspace => {
            app.tag_filter.pop();
            app.apply_filters();
        }
        KeyCode::Char(c) => {
            app.tag_filter.push(c);
            app.apply_filters();
        }
        _ => {}
    }
}

async fn handle_add_edit_mode(app: &mut App, key: event::KeyEvent) {
    if let Some(ModalType::AddEdit { is_edit, host, field_index }) = &mut app.modal {
        match key.code {
            KeyCode::Esc => {
                app.modal = None;
                app.input_mode = InputMode::Normal;
            }
            KeyCode::Enter => {
                // Save host
                if !host.alias.is_empty() && !host.ip_address.is_empty() {
                    if *is_edit {
                        if let Err(e) = app.db.update_host(host).await {
                            app.set_status_message(format!("Failed to update host: {}", e), Duration::from_secs(3));
                        }
                    } else {
                        match app.db.create_host(host).await {
                            Ok(_) => {
                                app.set_status_message("Host created successfully".to_string(), Duration::from_secs(2));
                            }
                            Err(e) => {
                                app.set_status_message(format!("Failed to create host: {}", e), Duration::from_secs(3));
                            }
                        }
                    }
                    app.load_hosts().await;
                    app.modal = None;
                    app.input_mode = InputMode::Normal;
                } else {
                    app.set_status_message("Alias and IP address are required".to_string(), Duration::from_secs(2));
                }
            }
            KeyCode::Tab => {
                *field_index = (*field_index + 1) % 8;
            }
            KeyCode::BackTab => {
                *field_index = if *field_index == 0 { 7 } else { *field_index - 1 };
            }
            KeyCode::Down => {
                *field_index = (*field_index + 1) % 8;
            }
            KeyCode::Up => {
                *field_index = if *field_index == 0 { 7 } else { *field_index - 1 };
            }
            KeyCode::Char('u') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                // Clear current field
                match *field_index {
                    0 => host.alias.clear(),
                    1 => host.hostname.clear(),
                    2 => host.ip_address.clear(),
                    3 => host.username.clear(),
                    4 => host.password_encrypted = Some(String::new()),
                    5 => host.private_key_path = Some(String::new()),
                    6 => host.port = 22,
                    7 => host.tags.clear(),
                    _ => {}
                }
            }
            KeyCode::Char('p') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                app.password_visible = !app.password_visible;
            }
            KeyCode::Backspace => {
                match *field_index {
                    0 => { host.alias.pop(); }
                    1 => { host.hostname.pop(); }
                    2 => { host.ip_address.pop(); }
                    3 => { host.username.pop(); }
                    4 => { 
                        if let Some(pw) = &mut host.password_encrypted {
                            pw.pop();
                        }
                    }
                    5 => {
                        if let Some(path) = &mut host.private_key_path {
                            path.pop();
                        }
                    }
                    6 => {
                        let port_str = host.port.to_string();
                        let new_port = port_str[..port_str.len().saturating_sub(1)].parse().unwrap_or(22);
                        host.port = new_port;
                    }
                    7 => { host.tags.pop(); }
                    _ => {}
                }
            }
            KeyCode::Char(c) => {
                match *field_index {
                    0 => host.alias.push(c),
                    1 => host.hostname.push(c),
                    2 => host.ip_address.push(c),
                    3 => host.username.push(c),
                    4 => {
                        if host.password_encrypted.is_none() {
                            host.password_encrypted = Some(String::new());
                        }
                        if let Some(pw) = &mut host.password_encrypted {
                            pw.push(c);
                        }
                    }
                    5 => {
                        if host.private_key_path.is_none() {
                            host.private_key_path = Some(String::new());
                        }
                        if let Some(path) = &mut host.private_key_path {
                            path.push(c);
                        }
                    }
                    6 => {
                        if c.is_ascii_digit() {
                            let new_port = format!("{}{}", host.port, c).parse().unwrap_or(22);
                            host.port = new_port.min(65535);
                        }
                    }
                    7 => host.tags.push(c),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

async fn handle_delete_mode(app: &mut App, key: event::KeyEvent) {
    if let Some(ModalType::DeleteConfirm { host_id, .. }) = app.modal {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                if let Err(e) = app.db.delete_host(host_id).await {
                    app.set_status_message(format!("Failed to delete host: {}", e), Duration::from_secs(3));
                } else {
                    app.set_status_message("Host deleted".to_string(), Duration::from_secs(2));
                }
                app.load_hosts().await;
                app.modal = None;
                app.input_mode = InputMode::Normal;
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                app.modal = None;
                app.input_mode = InputMode::Normal;
            }
            _ => {}
        }
    }
}

async fn handle_notes_mode(app: &mut App, key: event::KeyEvent) {
    if let Some(ModalType::Notes { host_id, notes }) = &mut app.modal {
        match key.code {
            KeyCode::Esc => {
                // Save notes
                if let Ok(Some(mut host)) = app.db.get_host(*host_id).await {
                    host.notes = notes.clone();
                    if let Err(e) = app.db.update_host(&host).await {
                        app.set_status_message(format!("Failed to save notes: {}", e), Duration::from_secs(3));
                    }
                }
                app.load_hosts().await;
                app.modal = None;
                app.input_mode = InputMode::Normal;
            }
            KeyCode::Backspace => {
                notes.pop();
            }
            KeyCode::Enter => {
                notes.push('\n');
            }
            KeyCode::Char(c) => {
                notes.push(c);
            }
            _ => {}
        }
    }
}

// ==================== Main ====================

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    
    // Initialize logging
    if args.debug {
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_target(true)
            .with_thread_ids(true)
            .with_file(true)
            .with_line_number(true)
            .init();
    }
    
    info!("Starting SSH Manager");
    
    // Initialize encryption (in production, derive from user password)
    let home = std::env::var("HOME")?;
    let key_path = format!("{}/.ss/master.key", home);

    let master_key = if Path::new(&key_path).exists() {
        let data = fs::read(&key_path)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[..32]);
        key
    } else {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key)?;
        fs::create_dir_all(format!("{}/.ss", home))?;
        fs::write(&key_path, &key)?;
        key
    };
    
    let encryption = Arc::new(EncryptionService::new(&master_key));
    let db = Arc::new(DatabaseService::new(encryption).await?);
    
    // Check for direct connection
    if let Some(alias) = args.connect {
        let hosts = db.get_all_hosts().await?;
        if let Some(host) = hosts.into_iter().find(|h| h.alias == alias) {
            let app = App::new(db);
            app.connect_to_host(&host).await;
            return Ok(());
        } else {
            eprintln!("Host with alias '{}' not found", alias);
            std::process::exit(1);
        }
    }
    
    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    
    // Create app and load hosts
    let mut app = App::new(db);
    app.load_hosts().await;
    
    // Main loop
    let res = run_app(&mut terminal, &mut app).await;
    
    // Cleanup
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;
    
    if let Err(err) = res {
        println!("Error: {:?}", err);
    }
    
    Ok(())
}

async fn run_app(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    while !app.should_quit {
        terminal.draw(|f| render_app(f, app))?;
        
        // Update status message timer
        if let Some((_, _duration)) = &app.status_message {
            // In a real implementation, you'd want to track elapsed time
            // For now, just keep it simple
        }
        
        if let Err(e) = handle_event(app).await {
            error!("Error handling event: {}", e);
        }
        
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    
    Ok(())
}