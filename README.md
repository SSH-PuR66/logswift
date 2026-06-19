
LogSift collapses them into patterns, ranks them by severity, and alerts you when something new appears or when a known pattern suddenly spikes.

The Problem
Application logs contain millions of lines. But those lines are really just a few dozen templates repeated with different variables.

2024-01-15 10:23:45 ERROR [192.168.1.1] Login failed for user_id=54892
2024-01-15 10:24:12 ERROR [10.0.0.15] Login failed for user_id=12345
2024-01-15 10:25:33 INFO [192.168.1.1] User session started successfully

logswift/
|-- logswift_0.py          # Main tool (single file, zero deps)
|-- test_logsift.py        # 50+ unit tests
|-- README.md              # This file
|-- LICENSE                # MIT License
|-- pyproject.toml         # PyPI packaging config
|-- config.example.json    # Configuration template
|-- .gitignore             # Git ignore rules
|-- index.html             # Documentation site (deployed to CF Pages)
|-- css/style.css           # Documentation styles
|-- js/demo.js              # Interactive browser demo
|-- .github/workflows/
|   |-- test.yml            # CI: test on push/PR
|   |-- deploy-docs.yml     # CD: auto-deploy docs to Cloudflare Requirements
Python 3.8+
Zero external dependencies (stdlib only)
Tested on Linux, macOS, Windows (WSL)
Roadmap
 Core pattern extraction engine
 Severity-ranked clustering
 Burst detection algorithm
 Novelty/baseline mode
 Multiple output formats (JSON, CSV, Markdown)
 Custom configuration support
 Comprehensive test suite
 Documentation site (Cloudflare Pages)
 Async I/O support for multi-gigabyte files
 PyPI package (pip install logswift)
 Web dashboard (real-time visualization)
 Logstash/Fluentd integration pluginAuthor
<p>
<strong>Sergio Rodriguez</strong><br>
<em>Iona University '26 -- B.S. Cybersecurity (Security Threat & Analysis)</em>
</p>

<p>
<a href="https://github.com/SSH-PuR66">
<img src="https://img.shields.io/badge/GitHub-SSH--PuR66-181717?logo=github" alt="GitHub">
</a>
<a href="https://www.linkedin.com/in/serg-rodriguez-453551275/">
<img src="https://img.shields.io/badge/LinkedIn-serg--rodriguez--453551275-0A66C2?logo=linkedin" alt="LinkedIn">
</a>
<a href="https://sergrdz.pages.dev">
<img src="https://img.shields.io/badge/Portfolio-sergrdz.pages.dev-F78166?logo=cloudflare" alt="Portfolio">
</a>
<a href="https://profile.hackthebox.com/profile/019ec20d-738b-70b4-b138-736fdb885fda">
<img src="https://img.shields.io/badge/HackTheBox-Profile-9FEF00?logo=hackthebox" alt="HackTheBox">
</a>
</p>

License
This project is licensed under the MIT License -- see the LICENSE file for details.

<p align="center">
<sub>Built with focus on blue team operations, security tooling, and making incident response faster.</sub>
</p>
```
