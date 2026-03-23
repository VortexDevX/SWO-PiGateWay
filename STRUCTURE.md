📁 pi-gateway/
├── 📁 config/
│ ├── 📄 dnsmasq.conf.template
│ └── 📄 nginx.conf
├── 📁 data/
├── 📁 portal/
│ ├── 📁 static/
│ │ ├── 📁 css/
│ │ │ └── 📄 style.css
│ │ ├── 📁 js/
│ │ │ └── 📄 main.js
│ │ └── 📁 vendor/
│ │ └── 📁 bootstrap/
│ │ ├── 📄 bootstrap.bundle.min.js
│ │ └── 📄 bootstrap.min.css
│ ├── 📁 templates/
│ │ ├── 📁 admin/
│ │ │ ├── 📄 base_admin.html
│ │ │ ├── 📄 create_admin.html
│ │ │ ├── 📄 dashboard.html
│ │ │ ├── 📄 health.html
│ │ │ ├── 📄 login.html
│ │ │ ├── 📄 logs.html
│ │ │ ├── 📄 manage_devices.html
│ │ │ └── 📄 manage_users.html
│ │ ├── 📄 base.html
│ │ ├── 📄 index.html
│ │ ├── 📄 login.html
│ │ ├── 📄 qr_setup.html
│ │ ├── 📄 register.html
│ │ ├── 📄 setup_totp.html
│ │ └── 📄 success.html
│ ├── 📄 **init**.py
│ ├── 📄 admin.py
│ ├── 📄 api_client.py
│ ├── 📄 auth.py
│ ├── 📄 main.py
│ ├── 📄 models.py
│ ├── 📄 utils.py
│ └── 📄 wsgi.py
├── 📁 scripts/
│ ├── 📄 boot_prep.sh
│ ├── 📄 clear_users_devices.py
│ ├── 📄 firewall.sh
│ ├── 📄 firewall_init.sh
│ ├── 📄 health_monitor.py
│ ├── 📄 session_cleanup.py
│ ├── 📄 start_all.sh
│ ├── 📄 start_services.sh
│ ├── 📄 stop_services.sh
│ └── 📄 system_setup.sh
├── 📁 tests/
│ ├── 📄 test_assets_local.py
│ └── 📄 test_auth_flow.py
├── 📄 .env.example
├── 📄 gunicorn.conf.py
├── 📄 requirements.txt
└── 📄 setup.sh
