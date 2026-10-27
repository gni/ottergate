package controlplane

const DashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ottergate</title>
    <style>
        :root {
            /* Standard system font families */
            --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            --font-mono: ui-monospace, SFMono-Regular, SF Mono, Menlo, Consolas, "Liberation Mono", monospace;

            /* Light theme variables */
            --bg-base: #f8fafc;
            --bg-card: #ffffff;
            --bg-muted: #f1f5f9;
            --border-color: #e2e8f0;
            --text-main: #0f172a;
            --text-muted: #64748b;
            
            --destructive: #ef4444;
            --destructive-hover: #dc2626;
            --info: #3b82f6;

            --radius: 6px;

            /* Theme dynamic colors */
            --primary: #2563eb;
            --primary-hover: #1d4ed8;
            --primary-glow: rgba(37, 99, 235, 0.15);
        }

        :root[data-color="blue"] {
            --primary: #2563eb;
            --primary-hover: #1d4ed8;
            --primary-glow: rgba(37, 99, 235, 0.15);
        }
        :root[data-color="emerald"] {
            --primary: #059669;
            --primary-hover: #047857;
            --primary-glow: rgba(5, 150, 105, 0.15);
        }
        :root[data-color="violet"] {
            --primary: #7c3aed;
            --primary-hover: #6d28d9;
            --primary-glow: rgba(124, 58, 237, 0.15);
        }
        :root[data-color="orange"] {
            --primary: #ea580c;
            --primary-hover: #c2410c;
            --primary-glow: rgba(234, 88, 12, 0.15);
        }

        .dark {
            /* Dark theme variables */
            --bg-base: #070a13;
            --bg-card: #0e1322;
            --bg-muted: #161c2e;
            --border-color: #1e293b;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            
            --destructive: #f87171;
            --destructive-hover: #ef4444;
            --info: #60a5fa;

            --primary: #3b82f6;
            --primary-hover: #60a5fa;
            --primary-glow: rgba(59, 130, 246, 0.25);
        }

        .dark[data-color="blue"] {
            --primary: #3b82f6;
            --primary-hover: #60a5fa;
            --primary-glow: rgba(59, 130, 246, 0.25);
        }
        .dark[data-color="emerald"] {
            --primary: #10b981;
            --primary-hover: #34d399;
            --primary-glow: rgba(16, 185, 129, 0.25);
        }
        .dark[data-color="violet"] {
            --primary: #a78bfa;
            --primary-hover: #c084fc;
            --primary-glow: rgba(167, 139, 250, 0.25);
        }
        .dark[data-color="orange"] {
            --primary: #fb923c;
            --primary-hover: #fdba74;
            --primary-glow: rgba(251, 146, 60, 0.25);
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            font-family: var(--font-sans);
            background-color: var(--bg-base);
            color: var(--text-main);
            min-height: 100vh;
            display: flex;
            overflow: hidden;
            font-size: 13px;
            transition: background-color 0.15s, color 0.15s;
        }

        /* App Layout Frame */
        .app-frame {
            display: flex;
            width: 100vw;
            height: 100vh;
            overflow: hidden;
        }

        /* Sidebar navigation */
        .sidebar {
            width: 250px;
            display: flex;
            flex-direction: column;
            height: 100%;
            border-right: 1px solid var(--border-color);
            background-color: var(--bg-card);
            flex-shrink: 0;
        }

        .brand-section {
            padding: 20px;
            display: flex;
            flex-direction: column;
            gap: 6px;
            border-bottom: 1px solid var(--border-color);
        }

        .brand-title {
            font-size: 18px;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: var(--text-main);
        }

        .brand-desc {
            font-size: 10px;
            color: var(--text-muted);
            text-transform: lowercase;
            font-weight: 500;
            letter-spacing: 0.05em;
        }

        .theme-toggle-container {
            margin-top: 10px;
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        .theme-btn {
            background-color: var(--bg-muted);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            padding: 5px 10px;
            cursor: pointer;
            color: var(--text-main);
            font-size: 11px;
            font-weight: 500;
            display: flex;
            align-items: center;
            gap: 6px;
            width: 100%;
            justify-content: center;
            text-transform: lowercase;
            user-select: none;
        }

        .theme-btn:hover {
            background-color: var(--border-color);
        }

        .color-dot.active {
            border-color: var(--text-main) !important;
            transform: scale(1.15);
        }

        .index-menu {
            flex: 1;
            display: flex;
            flex-direction: column;
            overflow: hidden;
        }

        .index-label {
            font-size: 10px;
            text-transform: lowercase;
            color: var(--text-muted);
            font-weight: 700;
            padding: 16px 20px 8px 20px;
            letter-spacing: 0.05em;
        }

        .index-list {
            display: flex;
            flex-direction: column;
            overflow-y: auto;
            flex: 1;
        }

        .index-item {
            cursor: pointer;
            display: flex;
            flex-direction: column;
            gap: 4px;
            color: var(--text-muted);
            user-select: none;
            padding: 10px 20px;
            border-bottom: 1px solid var(--border-color);
            background: transparent;
            transition: background-color 0.1s, color 0.1s;
        }

        .index-item:hover {
            color: var(--text-main);
            background-color: var(--bg-muted);
        }

        .index-item.active {
            color: var(--text-main);
            background-color: var(--bg-muted);
        }

        .index-header-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .index-name {
            font-size: 12px;
            font-weight: 600;
            text-transform: lowercase;
        }

        .index-ip-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .index-ip {
            font-family: var(--font-mono);
            font-size: 11px;
        }

        .index-network-tag {
            font-size: 9px;
            font-weight: 600;
            text-transform: lowercase;
            border: 1px solid var(--border-color);
            padding: 1px 4px;
            border-radius: 3px;
        }

        /* Workspace main panel */
        .workspace {
            flex: 1;
            display: flex;
            flex-direction: column;
            height: 100%;
            overflow: hidden;
        }

        .workspace-header {
            padding: 16px 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border-color);
            background-color: var(--bg-card);
            flex-shrink: 0;
        }

        .header-title h2 {
            font-size: 16px;
            font-weight: 600;
            color: var(--text-main);
            letter-spacing: -0.01em;
            text-transform: lowercase;
        }

        .header-title p {
            font-size: 11px;
            color: var(--text-muted);
            margin-top: 2px;
            text-transform: lowercase;
        }

        .tab-selectors {
            display: flex;
            gap: 6px;
        }

        .btn-ghost {
            background: transparent;
            border: 1px solid transparent;
            border-radius: var(--radius);
            cursor: pointer;
            color: var(--text-muted);
            font-size: 11px;
            font-weight: 600;
            padding: 6px 12px;
            text-transform: lowercase;
            transition: all 0.1s ease;
        }

        .btn-ghost:hover {
            color: var(--text-main);
            background-color: var(--bg-muted);
        }

        .btn-ghost.active {
            color: var(--text-main);
            background-color: var(--bg-muted);
            border-color: var(--border-color);
        }

        /* Metrics statistic strip */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            background-color: var(--bg-card);
            border-bottom: 1px solid var(--border-color);
            flex-shrink: 0;
        }

        .stat-block {
            padding: 12px 24px;
            display: flex;
            flex-direction: column;
            gap: 2px;
            border-right: 1px solid var(--border-color);
        }

        .stat-block:last-child {
            border-right: none;
        }

        .stat-label {
            font-size: 10px;
            text-transform: lowercase;
            color: var(--text-muted);
            font-weight: 600;
            letter-spacing: 0.05em;
        }

        .stat-figure {
            font-size: 20px;
            font-weight: 700;
            color: var(--text-main);
        }

        /* Feeds Panel Layout */
        .feed-split {
            flex: 1;
            display: grid;
            grid-template-columns: 1.15fr 0.85fr;
            overflow: hidden;
        }

        .feed-pane {
            padding: 16px 24px;
            display: flex;
            flex-direction: column;
            height: 100%;
            overflow: hidden;
            background-color: var(--bg-card);
        }

        .feed-split > .feed-pane:first-child {
            border-right: 1px solid var(--border-color);
        }

        .feed-pane-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 10px;
            margin-bottom: 12px;
        }

        .feed-pane-title {
            font-size: 12px;
            font-weight: 600;
            text-transform: lowercase;
            color: var(--text-main);
            letter-spacing: 0.05em;
        }

        .feed-content {
            flex: 1;
            overflow-y: auto;
            display: flex;
            flex-direction: column;
        }

        /* Log Table Entries */
        .log-row {
            display: flex;
            flex-direction: column;
            gap: 4px;
            padding: 10px 0;
            border-bottom: 1px solid var(--border-color);
        }

        .log-meta-bar {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 11px;
        }

        .status-dot {
            width: 5px;
            height: 5px;
            border-radius: 50%;
        }

        .dot-allow { background-color: var(--primary); }
        .dot-deny { background-color: var(--destructive); }
        .dot-info { background-color: var(--text-muted); }

        .log-type-tag {
            color: var(--text-muted);
            text-transform: lowercase;
            font-size: 9px;
            font-weight: 700;
            border: 1px solid var(--border-color);
            padding: 1px 5px;
            border-radius: 3px;
            letter-spacing: 0.05em;
        }

        .log-type-tag.localdns-tag {
            color: var(--info);
            border-color: var(--info);
            background-color: rgba(59, 130, 246, 0.06);
        }

        .log-server-id {
            color: var(--text-main);
            font-weight: 600;
        }

        .log-ip-badge {
            font-family: var(--font-mono);
            font-size: 10px;
            color: var(--text-muted);
        }

        .log-timestamp {
            color: var(--text-muted);
            margin-left: auto;
            font-family: var(--font-mono);
            font-size: 10px;
        }

        .log-desc {
            font-size: 12px;
            color: var(--text-main);
            line-height: 1.4;
        }

        .log-target-tag {
            font-family: var(--font-mono);
            font-size: 10px;
            color: var(--primary);
            background: var(--bg-muted);
            border: 1px solid var(--border-color);
            border-radius: 3px;
            padding: 2px 6px;
            display: inline-block;
            align-self: flex-start;
            margin-top: 4px;
        }

        .log-target-tag.localdns-target-tag {
            color: var(--info) !important;
            background: rgba(59, 130, 246, 0.03) !important;
            border-color: rgba(59, 130, 246, 0.15) !important;
        }

        /* gVisor Syscall Trace Console */
        .terminal-container {
            flex: 1;
            overflow-y: auto;
            font-family: var(--font-mono);
            font-size: 11px;
            color: var(--text-main);
            line-height: 1.5;
            background-color: var(--bg-base);
            border: 1px solid var(--border-color);
            padding: 12px;
            border-radius: var(--radius);
        }

        .terminal-row {
            margin-bottom: 6px;
            padding-bottom: 6px;
            border-bottom: 1px dashed var(--border-color);
        }

        .terminal-row-output {
            margin: 0;
            padding: 2px 0 2px 12px;
            border: none;
        }

        .term-prompt-char {
            color: var(--primary);
            margin-right: 4px;
        }

        .term-client-group {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            margin-right: 6px;
        }

        .term-client-label {
            color: var(--primary);
            font-weight: 600;
            text-transform: lowercase;
        }

        .term-ip-badge {
            color: var(--text-muted);
            font-size: 9px;
        }

        .term-command-text {
            color: var(--text-main);
            word-break: break-all;
        }

        .term-timestamp-label {
            color: var(--text-muted);
            font-size: 9px;
            float: right;
            margin-top: 2px;
        }

        .no-data-placeholder {
            text-align: left;
            color: var(--text-muted);
            font-size: 12px;
            text-transform: lowercase;
            padding: 10px 0;
            font-style: italic;
        }

        .filter-row {
            display: flex;
            gap: 4px;
        }

        .filter-lnk {
            font-size: 10px;
            color: var(--text-muted);
            text-decoration: none;
            cursor: pointer;
            text-transform: lowercase;
            font-weight: 600;
            padding: 3px 8px;
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            transition: all 0.1s ease;
        }

        .filter-lnk:hover, .filter-lnk.active {
            color: var(--text-main);
            border-color: var(--primary);
            background: var(--bg-muted);
        }

        /* Config layout */
        .config-layout {
            display: none;
            flex-direction: column;
            height: calc(100% - 60px);
            overflow-y: auto;
            background-color: var(--bg-base);
        }

        .config-section {
            padding: 20px;
            display: flex;
            flex-direction: column;
            gap: 12px;
            background-color: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
        }

        .config-section-title {
            font-size: 13px;
            font-weight: 600;
            text-transform: lowercase;
            color: var(--text-main);
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 6px;
            margin-bottom: 4px;
            letter-spacing: 0.05em;
        }

        .input-field {
            display: flex;
            height: 2rem;
            width: 100%;
            border-radius: var(--radius);
            border: 1px solid var(--border-color);
            background-color: var(--bg-base);
            color: var(--text-main);
            padding: 0.3rem 0.6rem;
            font-size: 12px;
        }

        .input-field:focus {
            outline: none;
            border-color: var(--primary);
            box-shadow: 0 0 0 2px var(--primary-glow);
        }

        .btn-primary {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            border-radius: var(--radius);
            font-size: 11px;
            font-weight: 600;
            cursor: pointer;
            background-color: var(--primary);
            color: #ffffff;
            border: 1px solid transparent;
            height: 2rem;
            padding: 0 12px;
            user-select: none;
            transition: all 0.1s ease;
        }

        .btn-primary:hover {
            background-color: var(--primary-hover);
        }

        .btn-secondary {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            border-radius: var(--radius);
            font-size: 11px;
            font-weight: 600;
            cursor: pointer;
            border: 1px solid var(--border-color);
            background-color: var(--bg-muted);
            color: var(--text-main);
            height: 2rem;
            padding: 0 12px;
            user-select: none;
            transition: all 0.1s ease;
        }

        .btn-secondary:hover {
            background-color: var(--border-color);
        }

        .btn-danger {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            border-radius: var(--radius);
            font-size: 11px;
            font-weight: 600;
            cursor: pointer;
            border: 1px solid var(--destructive);
            background-color: transparent;
            color: var(--destructive);
            height: 1.8rem;
            padding: 0 10px;
            user-select: none;
            transition: all 0.1s ease;
        }

        .btn-danger:hover {
            background-color: var(--destructive);
            color: #ffffff;
        }

        .cfg-grid-3 {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 12px;
        }

        .cfg-field {
            display: flex;
            flex-direction: column;
            gap: 4px;
        }

        .cfg-field label {
            font-size: 11px;
            font-weight: 600;
            color: var(--text-muted);
            text-transform: lowercase;
            font-family: var(--font-mono);
        }

        .chips-container {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
            padding: 8px;
            background: var(--bg-base);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            min-height: 42px;
            align-items: center;
        }

        .chip {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 2px 8px;
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 4px;
            font-size: 11px;
            font-family: var(--font-mono);
            color: var(--text-main);
        }

        .chip-del {
            cursor: pointer;
            color: var(--destructive);
            font-weight: bold;
            font-size: 12px;
            line-height: 1;
        }

        .chip-del:hover {
            color: var(--destructive-hover);
        }

        .host-card {
            border: 1px solid var(--border-color);
            background: var(--bg-card);
            border-radius: var(--radius);
            padding: 16px;
            display: flex;
            flex-direction: column;
            gap: 14px;
            margin-bottom: 16px;
        }

        .host-card-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 10px;
        }

        .url-rule-card {
            border: 1px dashed var(--border-color);
            background: var(--bg-base);
            border-radius: var(--radius);
            padding: 12px;
            margin-top: 8px;
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        /* Core diagnostics dashboard layout */
        .core-layout {
            display: none;
            flex-direction: column;
            height: calc(100% - 60px);
            overflow-y: auto;
            padding: 24px;
            gap: 20px;
        }

        .core-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
        }

        /* Auth Screen overlay */
        .auth-overlay {
            position: fixed;
            top: 0;
            left: 0;
            width: 100vw;
            height: 100vh;
            background-color: var(--bg-base);
            display: flex;
            justify-content: center;
            align-items: center;
            z-index: 10000;
        }

        .auth-card {
            border: 1px solid var(--border-color);
            background-color: var(--bg-card);
            padding: 24px;
            width: 380px;
            display: flex;
            flex-direction: column;
            gap: 16px;
            border-radius: var(--radius);
        }

        .auth-title {
            font-size: 16px;
            font-weight: 600;
            color: var(--text-main);
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 10px;
            text-transform: lowercase;
        }

        .auth-error {
            display: none;
            color: var(--destructive);
            font-size: 11px;
            font-family: var(--font-mono);
            border: 1px solid var(--destructive);
            background: rgba(239, 68, 68, 0.04);
            padding: 8px 12px;
            border-radius: var(--radius);
        }

        .form-group {
            display: flex;
            flex-direction: column;
            gap: 4px;
        }

        .form-group label {
            font-size: 10px;
            font-weight: 600;
            text-transform: lowercase;
            color: var(--text-muted);
            letter-spacing: 0.05em;
        }

        /* Proof-of-work overlays */
        .pow-overlay {
            position: fixed;
            top: 0;
            left: 0;
            width: 100vw;
            height: 100vh;
            background-color: rgba(0, 0, 0, 0.5);
            display: none;
            justify-content: center;
            align-items: center;
            z-index: 9999;
        }

        .pow-card {
            border: 1px solid var(--border-color);
            background-color: var(--bg-card);
            border-radius: var(--radius);
            padding: 20px;
            width: 340px;
            text-align: center;
            display: flex;
            flex-direction: column;
            gap: 12px;
        }

        .pow-spinner {
            width: 20px;
            height: 20px;
            border: 2px solid var(--border-color);
            border-top-color: var(--primary);
            border-radius: 50%;
            animation: spin 0.8s linear infinite;
            margin: 0 auto;
        }

        @keyframes spin {
            to { transform: rotate(360deg); }
        }

        .pow-title {
            font-size: 12px;
            font-weight: 600;
            text-transform: lowercase;
            color: var(--text-main);
        }

        .pow-desc {
            font-family: var(--font-mono);
            font-size: 10px;
            color: var(--text-muted);
        }

        ::-webkit-scrollbar {
            width: 5px;
            height: 5px;
        }
        ::-webkit-scrollbar-track {
            background: transparent;
        }
        ::-webkit-scrollbar-thumb {
            background: rgba(0, 0, 0, 0.12);
            border-radius: 3px;
        }
        .dark ::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.12);
        }
    </style>
</head>
<body>
    <div class="auth-overlay" id="authOverlay">
        <div class="auth-card">
            <h2 class="auth-title">ottergate // authorize</h2>
            <div class="auth-error" id="authError"></div>
            <div class="form-group">
                <label for="authApiKey">API Key Secret</label>
                <input type="password" class="input-field" id="authApiKey" placeholder="Enter session API Key...">
            </div>
            <div class="form-group">
                <label for="authDeviceId">Device Identifier</label>
                <input type="text" class="input-field" id="authDeviceId" placeholder="Enter workstation/device ID...">
            </div>
            <button class="btn-primary" onclick="submitAuth()">
                Establish Session
            </button>
        </div>
    </div>

    <div class="pow-overlay" id="powOverlay">
        <div class="pow-card">
            <div class="pow-spinner"></div>
            <h3 class="pow-title" id="powTitle">Solving Proof of Work Challenge</h3>
            <p class="pow-desc" id="powDesc">Finding numeric nonce for time-window hashing state...</p>
        </div>
    </div>

    <div class="app-frame">
        <aside class="sidebar" id="appSidebar">
            <div class="brand-section">
                <h1 class="brand-title">ottergate</h1>
                <p class="brand-desc">sandbox</p>
                <div class="theme-toggle-container">
                    <button class="theme-btn" onclick="toggleTheme()" title="Toggle Dark/Light Mode">
                        🌓 Toggle Dark Mode
                    </button>
                    <div class="color-dots-container" style="display: flex; gap: 8px; justify-content: center; margin-top: 8px;">
                        <span class="color-dot dot-blue" onclick="selectColor('blue')" title="blue theme" style="width: 14px; height: 14px; border-radius: 50%; background: #2563eb; cursor: pointer; border: 2px solid transparent; display: inline-block; box-sizing: border-box;"></span>
                        <span class="color-dot dot-emerald" onclick="selectColor('emerald')" title="emerald theme" style="width: 14px; height: 14px; border-radius: 50%; background: #059669; cursor: pointer; border: 2px solid transparent; display: inline-block; box-sizing: border-box;"></span>
                        <span class="color-dot dot-violet" onclick="selectColor('violet')" title="violet theme" style="width: 14px; height: 14px; border-radius: 50%; background: #7c3aed; cursor: pointer; border: 2px solid transparent; display: inline-block; box-sizing: border-box;"></span>
                        <span class="color-dot dot-orange" onclick="selectColor('orange')" title="orange theme" style="width: 14px; height: 14px; border-radius: 50%; background: #ea580c; cursor: pointer; border: 2px solid transparent; display: inline-block; box-sizing: border-box;"></span>
                    </div>
                </div>
            </div>
            <div class="index-menu" id="sandboxSidebarMenu">
                <span class="index-label">isolated sandboxes</span>
                <div class="index-list" id="clientList">
                    <div class="index-item active" id="clientAll" onclick="selectClient('all')">
                        <div class="index-header-row">
                            <span class="index-name">all clients</span>
                        </div>
                        <div class="index-ip-row">
                            <span class="index-ip">unified feed</span>
                            <span class="index-network-tag">gateway</span>
                        </div>
                    </div>
                </div>
            </div>
        </aside>

        <main class="workspace">
            <header class="workspace-header">
                <div class="header-title">
                    <h2>security audit</h2>
                    <p>Kernel isolation monitoring and transparent DNS/Firewall proxy telemetry</p>
                </div>
                <div class="tab-selectors">
                    <button class="btn-ghost active" id="tabTelemetryBtn" onclick="switchTab('telemetry')">telemetry feed</button>
                    <button class="btn-ghost" id="tabConfigBtn" onclick="switchTab('config')">infra configuration</button>
                    <button class="btn-ghost" id="tabCoreBtn" onclick="switchTab('core')">control plane core</button>
                </div>
            </header>

            <div id="clientIsolationBanner" style="display: none; padding: 10px 18px; margin: 0 24px 16px 24px; background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3); border-radius: var(--radius); align-items: center; justify-content: space-between;">
                <div style="display: flex; align-items: center; gap: 10px;">
                    <span style="font-size: 16px;">🛡️</span>
                    <div>
                        <strong style="color: #10b981; font-size: 11px; letter-spacing: 0.05em; text-transform: uppercase;">CLIENT ISOLATION ACTIVE:</strong>
                        <span id="isolatedClientTitle" style="font-family: var(--font-mono); font-size: 12px; color: var(--text-main); margin-left: 6px;">client-name</span>
                        <span id="isolatedClientIp" style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); margin-left: 8px;">[ip]</span>
                    </div>
                </div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span style="font-size: 10px; background: #10b981; color: white; padding: 2px 8px; border-radius: 4px; font-weight: 700; letter-spacing: 0.05em;">ZERO LATERAL MOVEMENT</span>
                    <button class="btn-ghost" onclick="selectClient('all')" style="font-size: 11px; padding: 2px 8px; height: 24px;">exit isolation</button>
                </div>
            </div>

            <section class="stats-grid" id="statsGrid">
                <div class="stat-block">
                    <span class="stat-label">Total Events</span>
                    <div class="stat-figure" id="metricTotal">0</div>
                </div>
                <div class="stat-block">
                    <span class="stat-label">Violations Dropped</span>
                    <div class="stat-figure" id="metricBlocked">0</div>
                </div>
                <div class="stat-block">
                    <span class="stat-label">DNS Queries Routed</span>
                    <div class="stat-figure" id="metricDns">0</div>
                </div>
                <div class="stat-block">
                    <span class="stat-label">Command Exec Traces</span>
                    <div class="stat-figure" id="metricExec">0</div>
                </div>
            </section>

            <div class="feed-split" id="telemetrySplit">
                <section class="feed-pane">
                    <header class="feed-pane-header">
                        <h3 class="feed-pane-title">Traffic & Violations</h3>
                        <div class="filter-row">
                            <span class="filter-lnk active" onclick="changeLogFilter('all', this)">all</span>
                            <span class="filter-lnk" onclick="changeLogFilter('dns', this)">dns</span>
                            <span class="filter-lnk" onclick="changeLogFilter('http', this)">http</span>
                            <span class="filter-lnk" onclick="changeLogFilter('firewall', this)">firewall</span>
                            <span class="filter-lnk" onclick="changeLogFilter('system', this)">system</span>
                        </div>
                    </header>
                    <div class="feed-content" id="logList">
                        <div class="no-data-placeholder">Awaiting secure network packets...</div>
                    </div>
                </section>

                <section class="feed-pane">
                    <header class="feed-pane-header">
                        <h3 class="feed-pane-title">gVisor Syscall Trace</h3>
                    </header>
                    <div class="terminal-container" id="terminalBody">
                        <div class="no-data-placeholder">Awaiting process traces from Sentry kernels...</div>
                    </div>
                </section>
            </div>

            <div class="config-layout" id="configLayout" style="padding: 24px; display: none;">
                <!-- Toolbar: View Switcher, Client Scope, Autosave Controls & Save Buttons -->
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; flex-wrap: wrap; gap: 12px; background: var(--bg-card); padding: 12px 16px; border: 1px solid var(--border-color); border-radius: var(--radius);">
                    <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                        <button class="btn-ghost active" id="btnCfgModeVisual" onclick="setCfgViewMode('visual')">visual editor</button>
                        <button class="btn-ghost" id="btnCfgModeRaw" onclick="setCfgViewMode('raw')">raw json</button>
                        <div style="height: 18px; width: 1px; background: var(--border-color); margin: 0 4px;"></div>
                        <span style="font-size: 11px; font-family: var(--font-mono); color: var(--text-muted); text-transform: lowercase;">profile scope:</span>
                        <select id="cfgProfileScope" class="input-field" style="height: 28px; font-size: 11px; font-family: var(--font-mono); min-width: 220px;" onchange="switchConfigProfileScope(this.value)">
                            <option value="__global__">🌐 Global Gateway (Base Config)</option>
                        </select>
                        <button type="button" class="btn-secondary" onclick="promptAddClientProfile()" style="height: 28px; font-size: 11px; padding: 0 8px;">+ client</button>
                    </div>
                    <div style="display: flex; gap: 14px; align-items: center;">
                        <label style="display: flex; align-items: center; gap: 6px; font-size: 11px; color: var(--text-main); cursor: pointer; user-select: none;">
                            <input type="checkbox" id="chkAutosave" checked onchange="toggleAutosave(this.checked)">
                            <span>autosave</span>
                        </label>
                        <span id="autosaveStatusBadge" style="font-family: var(--font-mono); font-size: 11px; padding: 3px 8px; border-radius: 4px; background: var(--bg-muted); border: 1px solid var(--border-color); color: #10b981; font-weight: 500;">✓ synced</span>
                        <button class="btn-primary" onclick="persistConfiguration(false)" style="text-transform: lowercase;">persist configuration</button>
                        <button class="btn-secondary" onclick="resetRawJsonConfig()" style="text-transform: lowercase;">reload</button>
                    </div>
                </div>

                <!-- Visual Mode Container -->
                <div id="cfgVisualView" style="display: flex; flex-direction: column; gap: 20px;">
                    <!-- Client Profile Header (Active when client scope is selected) -->
                    <div id="clientProfileBanner" style="display: none; flex-direction: column; gap: 14px; background: var(--bg-card); border: 1px solid rgba(16, 185, 129, 0.4); border-radius: var(--radius); padding: 16px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; border-bottom: 1px solid var(--border-color); padding-bottom: 10px;">
                            <div style="display: flex; align-items: center; gap: 10px;">
                                <span style="font-size: 20px;">👤</span>
                                <div>
                                    <div style="display: flex; align-items: center; gap: 8px;">
                                        <strong style="color: #10b981; font-size: 12px; font-family: var(--font-mono); text-transform: uppercase;">Client Profile Override</strong>
                                        <span id="cp_fileBadge" style="font-family: var(--font-mono); font-size: 11px; background: rgba(16, 185, 129, 0.15); color: #10b981; padding: 2px 8px; border-radius: 4px; border: 1px solid rgba(16, 185, 129, 0.3);">clientname-172200101.json</span>
                                    </div>
                                    <p style="font-size: 11px; color: var(--text-muted); margin: 2px 0 0 0;">Overrides base configuration. Elements different from base configs are saved to this file automatically.</p>
                                </div>
                            </div>
                            <div style="display: flex; gap: 8px;">
                                <button type="button" class="btn-danger" onclick="deleteCurrentClientProfile()" style="height: 28px; font-size: 11px;">delete profile</button>
                            </div>
                        </div>

                        <div class="cfg-grid-3">
                            <div class="cfg-field">
                                <label for="cp_clientName">Client Name</label>
                                <input type="text" class="input-field" id="cp_clientName" placeholder="clientname" oninput="onClientIdentityChanged()">
                            </div>
                            <div class="cfg-field">
                                <label for="cp_clientIp">Client IP / Subnet CIDR</label>
                                <input type="text" class="input-field" id="cp_clientIp" placeholder="172.20.0.101" oninput="onClientIdentityChanged()">
                            </div>
                            <div class="cfg-field">
                                <label>Target Filename (Auto-generated)</label>
                                <div id="cp_autoFilenameText" style="height: 32px; display: flex; align-items: center; padding: 0 10px; background: var(--bg-base); border: 1px solid var(--border-color); border-radius: var(--radius); font-family: var(--font-mono); font-size: 11px; color: var(--text-main);">clientname-172200101.json</div>
                            </div>
                        </div>

                        <!-- Client-Level Header Injections -->
                        <div style="margin-top: 6px;">
                            <label style="font-size: 11px; font-weight: 600; color: var(--text-muted); font-family: var(--font-mono); text-transform: lowercase; display: block; margin-bottom: 6px;">client-level request headers (injected into all outbound proxy traffic):</label>
                            <div id="cp_clientHeadersContainer" class="chips-container" style="min-height: 38px;"></div>
                            <div style="display: flex; gap: 6px; margin-top: 6px;">
                                <input type="text" class="input-field" id="cp_new_hdr_key" placeholder="Header-Name (e.g. X-Client-Id)" style="flex: 1;">
                                <input type="text" class="input-field" id="cp_new_hdr_val" placeholder="Header Value" style="flex: 1;">
                                <button type="button" class="btn-secondary" onclick="addClientHeader()">+ add header</button>
                            </div>
                        </div>
                    </div>
                    <!-- 1. Global Ports & Proxies -->
                    <div class="config-section">
                        <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border-color); padding-bottom: 6px; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
                            <h3 class="config-section-title" style="border-bottom: none; margin-bottom: 0; padding-bottom: 0;">Network Listeners & Upstream Proxies</h3>
                            <div style="display: flex; align-items: center; gap: 8px;">
                                <span style="font-size: 11px; font-family: var(--font-mono); color: var(--text-muted); text-transform: lowercase;">ipv6 routing:</span>
                                <button type="button" id="vf_enableIpv6Btn" class="btn-secondary" style="height: 26px; display: inline-flex; align-items: center; gap: 6px; padding: 0 10px; font-family: var(--font-mono); font-size: 11px; cursor: pointer;" onclick="toggleIpv6Setting()" aria-pressed="true" title="Toggle IPv6 network resolution and proxying">
                                    <span id="vf_enableIpv6Dot" style="width: 7px; height: 7px; border-radius: 50%; background: #10b981; display: inline-block;"></span>
                                    <span id="vf_enableIpv6Text" style="color: #10b981; font-weight: 600;">enabled</span>
                                </button>
                            </div>
                        </div>
                        <div class="cfg-grid-3">
                            <div class="cfg-field">
                                <label for="vf_port">DNS Port (UDP/TCP)</label>
                                <input type="number" class="input-field" id="vf_port" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_fallbackDns">Fallback DNS (IPv4)</label>
                                <input type="text" class="input-field" id="vf_fallbackDns" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_httpPort">HTTP Port</label>
                                <input type="number" class="input-field" id="vf_httpPort" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_httpsPort">HTTPS / SNI Port</label>
                                <input type="number" class="input-field" id="vf_httpsPort" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_dotPort">DoT Port (DNS over TLS)</label>
                                <input type="number" class="input-field" id="vf_dotPort" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_dohPort">DoH Port (DNS over HTTPS)</label>
                                <input type="number" class="input-field" id="vf_dohPort" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_upstreamHttpProxy">Global Upstream HTTP Proxy</label>
                                <input type="text" class="input-field" id="vf_upstreamHttpProxy" placeholder="http://proxy:8080" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_upstreamHttpsProxy">Global Upstream HTTPS Proxy</label>
                                <input type="text" class="input-field" id="vf_upstreamHttpsProxy" placeholder="http://proxy:8080" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_upstreamNoProxy">No-Proxy Exclusions</label>
                                <input type="text" class="input-field" id="vf_upstreamNoProxy" placeholder="localhost,127.0.0.1,.local" onchange="onVisualFieldChange()">
                            </div>
                        </div>
                    </div>

                    <!-- 2. Performance, Caching & Rate Limits -->
                    <div class="config-section">
                        <h3 class="config-section-title">Performance, Caching & Rate Limiting</h3>
                        <div class="cfg-grid-3">
                            <div class="cfg-field">
                                <label for="vf_maxTcpConnections">Max TCP Connections</label>
                                <input type="number" class="input-field" id="vf_maxTcpConnections" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_tcpIdleTimeoutMs">TCP Idle Timeout (ms, 0 = unlimited)</label>
                                <input type="number" class="input-field" id="vf_tcpIdleTimeoutMs" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_rateLimitMaxRequests">Rate Limit Requests</label>
                                <input type="number" class="input-field" id="vf_rateLimitMaxRequests" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_rateLimitWindowMs">Rate Limit Window (ms)</label>
                                <input type="number" class="input-field" id="vf_rateLimitWindowMs" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_dnsCacheMaxSize">DNS Cache Max Records</label>
                                <input type="number" class="input-field" id="vf_dnsCacheMaxSize" onchange="onVisualFieldChange()">
                            </div>
                            <div class="cfg-field">
                                <label for="vf_dnsCacheTtlMs">DNS Cache TTL (ms)</label>
                                <input type="number" class="input-field" id="vf_dnsCacheTtlMs" onchange="onVisualFieldChange()">
                            </div>
                        </div>
                    </div>

                    <!-- 3. Firewall Rules -->
                    <div class="config-section">
                        <h3 class="config-section-title">Firewall & Egress Security Policies</h3>
                        <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 8px;">
                            <label style="font-size: 11px; font-weight: 600; color: var(--text-muted); font-family: var(--font-mono);">default egress policy:</label>
                            <select id="vf_defaultPolicy" class="input-field" style="width: 180px;" onchange="onVisualFieldChange()">
                                <option value="deny">deny (strict fail-closed)</option>
                                <option value="allow">allow (permissive)</option>
                            </select>
                        </div>
                        <div class="cfg-grid-3">
                            <div class="cfg-field">
                                <label>Allowlist Domains</label>
                                <div id="vf_chips_allowlist_domains" class="chips-container"></div>
                                <div style="display: flex; gap: 6px; margin-top: 4px;">
                                    <input type="text" class="input-field" id="input_add_allowlist_domains" placeholder="*.example.com" onkeydown="if(event.key==='Enter') addChipItem('allowlist_domains')">
                                    <button class="btn-secondary" onclick="addChipItem('allowlist_domains')">+</button>
                                </div>
                            </div>
                            <div class="cfg-field">
                                <label>Blocklist Domains</label>
                                <div id="vf_chips_blocklist_domains" class="chips-container"></div>
                                <div style="display: flex; gap: 6px; margin-top: 4px;">
                                    <input type="text" class="input-field" id="input_add_blocklist_domains" placeholder="malicious.com" onkeydown="if(event.key==='Enter') addChipItem('blocklist_domains')">
                                    <button class="btn-secondary" onclick="addChipItem('blocklist_domains')">+</button>
                                </div>
                            </div>
                            <div class="cfg-field">
                                <label>Allowlist IPs</label>
                                <div id="vf_chips_allowlist_ips" class="chips-container"></div>
                                <div style="display: flex; gap: 6px; margin-top: 4px;">
                                    <input type="text" class="input-field" id="input_add_allowlist_ips" placeholder="172.21.0.100" onkeydown="if(event.key==='Enter') addChipItem('allowlist_ips')">
                                    <button class="btn-secondary" onclick="addChipItem('allowlist_ips')">+</button>
                                </div>
                            </div>
                            <div class="cfg-field">
                                <label>Blocklist IPs</label>
                                <div id="vf_chips_blocklist_ips" class="chips-container"></div>
                                <div style="display: flex; gap: 6px; margin-top: 4px;">
                                    <input type="text" class="input-field" id="input_add_blocklist_ips" placeholder="100.100.100.200" onkeydown="if(event.key==='Enter') addChipItem('blocklist_ips')">
                                    <button class="btn-secondary" onclick="addChipItem('blocklist_ips')">+</button>
                                </div>
                            </div>
                            <div class="cfg-field">
                                <label>Allowlist CIDR Ranges</label>
                                <div id="vf_chips_allowlist_ranges" class="chips-container"></div>
                                <div style="display: flex; gap: 6px; margin-top: 4px;">
                                    <input type="text" class="input-field" id="input_add_allowlist_ranges" placeholder="0.0.0.0/0" onkeydown="if(event.key==='Enter') addChipItem('allowlist_ranges')">
                                    <button class="btn-secondary" onclick="addChipItem('allowlist_ranges')">+</button>
                                </div>
                            </div>
                            <div class="cfg-field">
                                <label>Blocklist CIDR Ranges</label>
                                <div id="vf_chips_blocklist_ranges" class="chips-container"></div>
                                <div style="display: flex; gap: 6px; margin-top: 4px;">
                                    <input type="text" class="input-field" id="input_add_blocklist_ranges" placeholder="10.0.0.0/8" onkeydown="if(event.key==='Enter') addChipItem('blocklist_ranges')">
                                    <button class="btn-secondary" onclick="addChipItem('blocklist_ranges')">+</button>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- 4. Hosts, Proxies & URL Header Rules -->
                    <div class="config-section">
                        <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border-color); padding-bottom: 6px; margin-bottom: 12px;">
                            <h3 class="config-section-title" style="border-bottom: none; margin-bottom: 0; padding-bottom: 0;">Configured Hosts, Proxy Routing & URL Rules</h3>
                            <button class="btn-primary" onclick="addVisualHost()" style="text-transform: lowercase;">+ add host</button>
                        </div>
                        <div id="visualHostsContainer"></div>
                    </div>
                </div>

                <!-- Raw JSON Mode Container -->
                <div id="cfgRawView" style="display: none; flex-direction: column; flex: 1; height: 100%;">
                    <p style="font-size: 11px; color: var(--text-muted); margin-bottom: 8px; text-transform: lowercase;">edit the active server configuration directly in raw JSON format. validation and component hot-reloads execute automatically.</p>
                    <textarea id="cfgRawJsonTextarea" style="font-family: var(--font-mono); font-size: 12px; flex: 1; min-height: 480px; resize: vertical; width: 100%; border: 1px solid var(--border-color); border-radius: var(--radius); padding: 16px; background: var(--bg-base); color: var(--text-main); line-height: 1.6;" spellcheck="false" oninput="onRawJsonInput()"></textarea>
                </div>
            </div>

            <div class="core-layout" id="coreLayout">
                <div class="core-grid">
                    <div class="config-section" style="grid-column: span 2;">
                        <h3 class="config-section-title">Operational Data Flow Pipeline</h3>
                        <div style="font-family: var(--font-mono); font-size: 11px; background: rgba(0,0,0,0.02); padding: 20px; border: 1px solid var(--border-color); line-height: 1.8; color: var(--primary); overflow-x: auto; border-radius: var(--radius);">
                            <pre style="margin: 0; white-space: pre;">
  [ Workstation Browser ] ───( X-Api-Key )───► [ Timing-Safe HMAC Guard ] ───( X-Pow-Nonce )───► [ Atomic Configuration Persistence ]
                                                      │                                                │
                                                      ▼                                                ▼
                                              [ API AUTH: OK ]                                 [ DAEMON LIVE RELOAD ]
                            </pre>
                        </div>
                    </div>

                    <div class="config-section">
                        <h3 class="config-section-title">System Core Parameters</h3>
                        <div style="font-family: var(--font-mono); font-size: 12px; line-height: 2.2; color: var(--text-main); opacity: 0.95;">
                            <div>├─ listen_port         :: <span id="corePort" style="color: var(--primary); font-weight: 500;">...</span></div>
                            <div>├─ unix_socket_path    :: <span id="coreSocketPath" style="color: var(--primary); font-weight: 500;">...</span></div>
                            <div>├─ persistent_storage  :: <span id="coreConfigFilePath" style="color: var(--primary); font-weight: 500; font-size: 11px;">...</span></div>
                            <div>├─ active_subscribers  :: <span id="coreSubscribersCount" style="color: var(--primary); font-weight: 500;">...</span> callback reloading daemons</div>
                            <div>└─ tls_channel_mode    :: <span id="coreTlsEnabled" style="color: var(--primary); font-weight: 500;">...</span></div>
                        </div>
                    </div>

                    <div class="config-section">
                        <h3 class="config-section-title">Active Cryptographic Keyring</h3>
                        <div style="font-family: var(--font-mono); font-size: 12px; line-height: 2.2; color: var(--text-main); opacity: 0.95;">
                            <div>├─ expected_api_hash   :: <span id="coreExpectedApiKeyHash" style="color: var(--primary); font-weight: 500; font-size: 11px;">...</span></div>
                            <div>├─ blind_index_salt    :: <span id="coreBlindIndexSalt" style="color: var(--primary); font-weight: 500; font-size: 11px;">...</span></div>
                            <div>├─ active_pow_epoch    :: Epoch Window #<span id="coreCurrentPoWWindow" style="color: var(--primary); font-weight: 500;">...</span></div>
                            <div>└─ challenge_nonces    :: <span id="coreSeenNoncesCount" style="color: var(--primary); font-weight: 500;">...</span> unique challenges processed</div>
                        </div>
                    </div>

                    <div class="config-section" style="grid-column: span 2;">
                        <h3 class="config-section-title">gVisor Secure Sandbox Isolation Status</h3>
                        <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; font-family: var(--font-sans); font-size: 13px;">
                            <div style="padding: 16px; border: 1px solid var(--border-color); background: var(--bg-muted); border-radius: var(--radius); display: flex; flex-direction: column; gap: 6px;">
                                <span style="font-weight: 700; color: var(--text-main); display: flex; align-items: center; gap: 6px;">🛡️ Sandbox Engine</span>
                                <span style="font-size: 11px; color: var(--text-muted);">runtime :: <strong style="color: var(--primary);">gVisor (runsc)</strong></span>
                                <span style="font-size: 11px; color: var(--text-muted);">interception :: <strong style="color: var(--primary);">systrap (syscall trap)</strong></span>
                                <span style="font-size: 11px; color: var(--text-muted);">security :: <strong style="color: #10b981;">sentry jailed kernel</strong></span>
                            </div>
                            <div style="padding: 16px; border: 1px solid var(--border-color); background: var(--bg-muted); border-radius: var(--radius); display: flex; flex-direction: column; gap: 6px;">
                                <span style="font-weight: 700; color: var(--text-main); display: flex; align-items: center; gap: 6px;">🌐 Network Virtualization</span>
                                <span style="font-size: 11px; color: var(--text-muted);">network stack :: <strong style="color: var(--primary);">netstack (user-space Go)</strong></span>
                                <span style="font-size: 11px; color: var(--text-muted);">isolation :: <strong style="color: var(--primary);">fully host-decoupled</strong></span>
                                <span style="font-size: 11px; color: var(--text-muted);">proxy binding :: <strong style="color: #10b981;">transparent iptables redirect</strong></span>
                            </div>
                            <div style="padding: 16px; border: 1px solid var(--border-color); background: var(--bg-muted); border-radius: var(--radius); display: flex; flex-direction: column; gap: 6px;">
                                <span style="font-weight: 700; color: var(--text-main); display: flex; align-items: center; gap: 6px;">📂 Secure Filesystem</span>
                                <span style="font-size: 11px; color: var(--text-muted);">file access protocol :: <strong style="color: var(--primary);">gofer (9p / client-server)</strong></span>
                                <span style="font-size: 11px; color: var(--text-muted);">host path leakage :: <strong style="color: #10b981;">mitigated (no direct raw access)</strong></span>
                                <span style="font-size: 11px; color: var(--text-muted);">volume mounting :: <strong style="color: var(--primary);">chrooted namespaces</strong></span>
                            </div>
                        </div>
                        <div style="font-family: var(--font-sans); font-size: 11px; color: var(--text-muted); margin-top: 12px; border-top: 1px dashed var(--border-color); padding-top: 12px; display: flex; align-items: center; justify-content: space-between;">
                            <span>CPU Side-Channel Protections: <strong style="color: #10b981;">active (Spectre/Meltdown V4 sandboxed mitigations)</strong></span>
                            <span>Sentry emulation interface: <strong style="color: var(--primary);">emulated Linux ABI 5.15.0</strong></span>
                        </div>
                    </div>
                </div>
            </div>
        </main>
    </div>

    <script>
        let currentClient = 'all';
        let logFilter = 'all';
        let lastFilter = '';
        let allLogs = [];
        let discoveredClients = {};
        let activeTab = 'telemetry';
        let serverConfig = null;

        // Custom string hasher to generate deterministic DOM IDs
        function hashCode(str) {
            let hash = 0;
            for (let i = 0; i < str.length; i++) {
                hash = ((hash << 5) - hash) + str.charCodeAt(i);
                hash |= 0; 
            }
            return Math.abs(hash);
        }

        function escapeHtml(str) {
            if (!str) return '';
            return str
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#039;");
        }

        function getAuthHeaders() {
            return {
                'X-Api-Key': localStorage.getItem('ottergate_api_key') || '',
                'X-Device-Id': localStorage.getItem('ottergate_device_id') || ''
            };
        }

        async function submitAuth() {
            const apiVal = document.getElementById('authApiKey').value.trim();
            const devVal = document.getElementById('authDeviceId').value.trim();
            const errorBox = document.getElementById('authError');

            if (!apiVal || !devVal) {
                errorBox.innerText = "AUTHENTICATION ERROR :: Missing credentials.";
                errorBox.style.display = "block";
                return;
            }

            localStorage.setItem('ottergate_api_key', apiVal);
            localStorage.setItem('ottergate_device_id', devVal);

            try {
                const resp = await fetch('/api/v1/containers', {
                    headers: { 'X-Api-Key': apiVal, 'X-Device-Id': devVal }
                });

                if (resp.ok) {
                    document.getElementById('authOverlay').style.display = 'none';
                    syncData();
                    setInterval(syncData, 2000);
                } else {
                    const errData = await resp.json().catch(() => ({}));
                    localStorage.removeItem('ottergate_api_key');
                    localStorage.removeItem('ottergate_device_id');
                    errorBox.innerText = "AUTHORIZATION DENIED :: " + (errData.error || "Invalid Secret Credentials");
                    errorBox.style.display = "block";
                }
            } catch (err) {
                localStorage.removeItem('ottergate_api_key');
                localStorage.removeItem('ottergate_device_id');
                errorBox.innerText = "NETWORKING EXCEPTION :: Failed to authenticate: " + err.message;
                errorBox.style.display = "block";
            }
        }

        function switchTab(tab) {
            activeTab = tab;
            const teleBtn = document.getElementById('tabTelemetryBtn');
            const confBtn = document.getElementById('tabConfigBtn');
            const coreBtn = document.getElementById('tabCoreBtn');

            teleBtn.classList.remove('active');
            confBtn.classList.remove('active');
            coreBtn.classList.remove('active');

            document.getElementById('statsGrid').style.display = 'none';
            document.getElementById('telemetrySplit').style.display = 'none';
            document.getElementById('configLayout').style.display = 'none';
            document.getElementById('coreLayout').style.display = 'none';

            const appSidebar = document.getElementById('appSidebar');
            if (appSidebar) {
                appSidebar.style.display = (tab === 'telemetry') ? 'flex' : 'none';
            }

            if (tab === 'telemetry') {
                teleBtn.classList.add('active');
                document.getElementById('statsGrid').style.display = 'grid';
                document.getElementById('telemetrySplit').style.display = 'grid';
            } else if (tab === 'config') {
                confBtn.classList.add('active');
                document.getElementById('configLayout').style.display = 'flex';
                renderConfigTab();
            } else if (tab === 'core') {
                coreBtn.classList.add('active');
                document.getElementById('coreLayout').style.display = 'flex';
                syncControlPlaneStatus();
            }
        }

        function selectClient(client) {
            currentClient = client;
            document.querySelectorAll('.index-item').forEach(c => c.classList.remove('active'));
            const cardId = client === 'all' ? 'clientAll' : 'client_' + client.replace(/[^a-zA-Z0-9_-]/g, '_');
            const card = document.getElementById(cardId);
            if (card) card.classList.add('active');
            
            const banner = document.getElementById('clientIsolationBanner');
            if (banner) {
                if (client === 'all') {
                    banner.style.display = 'none';
                } else {
                    banner.style.display = 'flex';
                    document.getElementById('isolatedClientTitle').innerText = client;
                    let foundIp = Object.keys(discoveredClients).find(k => discoveredClients[k] === client) || client;
                    document.getElementById('isolatedClientIp').innerText = '[' + foundIp + ']';
                }
            }

            containerClear();
            updateMetrics();
            renderLogs();
            renderTerminal();
        }

        function containerClear() {
            document.getElementById('logList').innerHTML = '';
            document.getElementById('terminalBody').innerHTML = '';
            lastFilter = 'rebuilt';
        }

        function changeLogFilter(filter, btn) {
            logFilter = filter;
            document.querySelectorAll('.filter-lnk').forEach(t => t.classList.remove('active'));
            btn.classList.add('active');
            renderLogs();
        }

        async function syncData() {
            if (document.getElementById('authOverlay').style.display !== 'none') {
                return;
            }

            try {
                try {
                    const clResp = await fetch('/api/v1/clients', { headers: getAuthHeaders() });
                    if (clResp.ok) {
                        const clList = await clResp.json();
                        clList.forEach(c => {
                            if (c.ip && c.name) discoveredClients[c.ip] = c.name;
                        });
                    }
                } catch(e) {}

                const clientsResp = await fetch('/api/v1/containers', { headers: getAuthHeaders() });
                if (clientsResp.status === 401 || clientsResp.status === 403) {
                    document.getElementById('authOverlay').style.display = 'flex';
                    return;
                }

                if (clientsResp.ok) {
                    const conts = await clientsResp.json();
                    Object.assign(discoveredClients, conts);
                }

                const logsResp = await fetch('/api/v1/logs', { headers: getAuthHeaders() });
                if (logsResp.ok) {
                    allLogs = await logsResp.json();
                    updateClientsList();
                    updateMetrics();
                    renderLogs();
                    renderTerminal();
                }

                if (!serverConfig) {
                    const cfgResp = await fetch('/api/v1/config', { headers: getAuthHeaders() });
                    if (cfgResp.ok) {
                        serverConfig = await cfgResp.json();
                        if (activeTab === 'config') {
                            renderConfigTab();
                        }
                    }
                }

                if (activeTab === 'core') {
                    syncControlPlaneStatus();
                }
            } catch (err) {
                console.error("Subsystem synchronization failed:", err);
            }
        }

        function updateClientsList() {
            const list = document.getElementById('clientList');
            const activeIds = new Set();
            activeIds.add('clientAll');

            const clientStats = {};
            Object.entries(discoveredClients).forEach(([ip, name]) => {
                clientStats[ip] = {
                    ip: ip,
                    name: name || ('sandbox-' + ip.replace(/[\.:]/g, '-')),
                    total: 0,
                    blocked: 0
                };
            });

            allLogs.forEach(l => {
                if (l.client_ip && l.client_ip !== '127.0.0.1' && l.client_ip !== '::1' && l.client_ip !== 'system' && l.client_ip !== 'gateway') {
                    if (!clientStats[l.client_ip]) {
                        clientStats[l.client_ip] = {
                            ip: l.client_ip,
                            name: discoveredClients[l.client_ip] || ('sandbox-' + l.client_ip.replace(/[\.:]/g, '-')),
                            total: 0,
                            blocked: 0
                        };
                        discoveredClients[l.client_ip] = clientStats[l.client_ip].name;
                    }
                    clientStats[l.client_ip].total++;
                    if (l.status === 'deny') {
                        clientStats[l.client_ip].blocked++;
                    }
                }
            });

            let counter = 1;
            Object.values(clientStats).forEach(c => {
                const clientId = c.name;
                const cardId = 'client_' + clientId.replace(/[^a-zA-Z0-9_-]/g, '_');
                activeIds.add(cardId);
                const prefixNum = String(counter++).padStart(2, '0');
                
                let card = document.getElementById(cardId);
                if (!card) {
                    card = document.createElement('div');
                    card.id = cardId;
                    card.onclick = () => selectClient(c.name);
                    list.appendChild(card);
                }
                
                card.className = 'index-item' + (currentClient === c.name || currentClient === c.ip ? ' active' : '');
                
                const escName = escapeHtml(c.name.toLowerCase());
                const escIp = escapeHtml(c.ip);
                const escPrefix = escapeHtml(prefixNum);
                const escBlocked = c.blocked;
                
                const expectedHtml = 
                    '<div class="index-header-row">' +
                        '<span class="index-name"><span class="index-num">' + escPrefix + ' //</span> ' + escName + '</span>' +
                        (escBlocked > 0 ? '<span style="font-size: 10px; color: var(--destructive); font-weight: 700;">' + escBlocked + ' drop</span>' : '') +
                    '</div>' +
                    '<div class="index-ip-row">' +
                        '<span class="index-ip">' + escIp + '</span>' +
                        '<span class="index-network-tag" style="color: #10b981; border-color: rgba(16,185,129,0.3);">isolated</span>' +
                    '</div>';
                
                if (card.innerHTML !== expectedHtml) {
                    card.innerHTML = expectedHtml;
                }
            });

            const items = list.querySelectorAll('.index-item');
            items.forEach(item => {
                if (item.id && !activeIds.has(item.id)) {
                    item.remove();
                }
            });
        }

        function updateMetrics() {
            const logsToCount = currentClient === 'all' 
                ? allLogs 
                : allLogs.filter(l => {
                    const resolvedName = (discoveredClients[l.client_ip] || l.client_ip).toLowerCase();
                    return resolvedName === currentClient.toLowerCase() || l.client_ip === currentClient;
                });
            document.getElementById('metricTotal').innerText = logsToCount.length;
            document.getElementById('metricBlocked').innerText = logsToCount.filter(l => l.status === 'deny').length;
            document.getElementById('metricDns').innerText = logsToCount.filter(l => l.type === 'dns' || l.type === 'localdns').length;
            document.getElementById('metricExec').innerText = logsToCount.filter(l => l.type === 'command').length;
        }

        function renderLogs() {
            const container = document.getElementById('logList');
            const filtered = allLogs.filter(l => {
                if (l.type === 'command') return false;
                if (l.type !== 'system') {
                    const resolvedName = discoveredClients[l.client_ip] || l.client_ip;
                    if (currentClient !== 'all' && resolvedName !== currentClient) return false;
                } else {
                    if (currentClient !== 'all') return false;
                }
                if (logFilter === 'all') return true;
                if (logFilter === 'firewall') {
                    return l.type === 'firewall' || l.status === 'deny';
                }
                return l.type === logFilter || (logFilter === 'dns' && l.type === 'localdns');
            });

            if (logFilter !== lastFilter) {
                container.innerHTML = '';
                lastFilter = logFilter;
            }

            if (filtered.length === 0) {
                if (!container.querySelector('.no-data-placeholder')) {
                    container.innerHTML = '<div class="no-data-placeholder">No matching events recorded.</div>';
                }
                return;
            }

            const placeholder = container.querySelector('.no-data-placeholder');
            if (placeholder) placeholder.remove();

            const activeIds = new Set();

            for (let i = filtered.length - 1; i >= 0; i--) {
                const log = filtered[i];
                const cleanTarget = (log.target || '').replace(/[^a-zA-Z0-9]/g, '');
                
                const logId = 'log_' + log.timestamp.replace(/[^a-zA-Z0-9]/g, '') + '_' + hashCode(log.details || '');
                activeIds.add(logId);

                if (!document.getElementById(logId)) {
                    const item = document.createElement('div');
                    item.className = 'log-row';
                    item.id = logId;

                    const timeStr = new Date(log.timestamp).toLocaleTimeString();
                    const dotClass = log.status === 'deny' ? 'dot-deny' : (log.status === 'allow' ? 'dot-allow' : 'dot-info');
                    const resolvedName = (discoveredClients[log.client_ip] || log.client_ip).toLowerCase();
                    const cleanIp = log.client_ip;

                    let clientGroupHtml = '';
                    if (log.type === 'system') {
                        clientGroupHtml = '<span class="log-server-id" style="color: var(--primary);">system</span><span class="log-ip-badge">[ gateway ]</span>';
                    } else {
                        clientGroupHtml = '<span class="log-server-id">' + escapeHtml(resolvedName) + '</span><span class="log-ip-badge">[ ' + escapeHtml(cleanIp) + ' ]</span>';
                    }

                    let typeClass = 'log-type-tag';
                    let typeLabel = log.type;
                    if (log.type === 'localdns') {
                        typeClass = 'log-type-tag localdns-tag';
                        typeLabel = 'local dns';
                    }

                    let html = 
                        '<div class="log-meta-bar">' +
                            '<span class="status-dot ' + dotClass + '"></span>' +
                            '<span class="' + typeClass + '">' + escapeHtml(typeLabel) + '</span>' +
                            clientGroupHtml +
                            '<span class="log-timestamp">' + escapeHtml(timeStr) + '</span>' +
                        '</div>' +
                        '<div class="log-desc">' + escapeHtml(log.details) + '</div>';

                    if (log.target) {
                        const targetClass = log.type === 'localdns' ? 'log-target-tag localdns-target-tag' : 'log-target-tag';
                        html += '<div class="' + targetClass + '">' + escapeHtml(log.target) + '</div>';
                    }
                    item.innerHTML = html;
                    container.insertBefore(item, container.firstChild);
                }
            }

            Array.from(container.children).forEach(child => {
                if (child.id && !activeIds.has(child.id)) {
                    child.remove();
                }
            });
        }

        function renderTerminal() {
            const term = document.getElementById('terminalBody');
            const cmdLogs = allLogs.filter(l => {
                if (l.type !== 'command') return false;
                const resolvedName = discoveredClients[l.client_ip] || l.client_ip;
                if (currentClient !== 'all' && resolvedName !== currentClient && l.client_ip !== currentClient) return false;
                return true;
            });

            if (cmdLogs.length === 0) {
                if (term.children.length === 0 || term.querySelector('.no-data-placeholder')) {
                    term.innerHTML = '<div class="no-data-placeholder">Awaiting process traces from Sentry kernels...</div>';
                }
                return;
            }

            const placeholder = term.querySelector('.no-data-placeholder');
            if (placeholder) placeholder.remove();

            const activeIds = new Set();

            for (let i = cmdLogs.length - 1; i >= 0; i--) {
                const log = cmdLogs[i];
                const cmdId = 'cmd_' + log.timestamp.replace(/[^a-zA-Z0-9]/g, '') + '_' + hashCode(log.details || '');
                activeIds.add(cmdId);

                if (!document.getElementById(cmdId)) {
                    const line = document.createElement('div');
                    line.id = cmdId;

                    const timeStr = new Date(log.timestamp).toLocaleTimeString();
                    const resolvedName = (discoveredClients[log.client_ip] || log.client_ip).toLowerCase();
                    const cleanIp = log.client_ip;
                    
                    if (log.target === 'output') {
                        line.className = 'terminal-row-output';
                        line.innerHTML = '<div class="term-command-text" style="color: var(--text-muted); font-family: var(--font-mono); white-space: pre-wrap;">' + escapeHtml(log.details) + '</div>';
                    } else {
                        line.className = 'terminal-row';
                        line.innerHTML = 
                            '<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; margin-top: 8px;">' +
                                '<span>' +
                                    '<span class="term-prompt-char">#</span>' +
                                    '<span class="term-client-label">' + escapeHtml(resolvedName) + '</span> ' +
                                    '<span class="term-ip-badge">[ ' + escapeHtml(cleanIp) + ' ]</span>' +
                                '</span>' +
                                '<span class="term-timestamp-label">' + escapeHtml(timeStr) + '</span>' +
                            '</div>' +
                            '<div class="term-command-text" style="padding-left: 12px; color: var(--text-main);">' + escapeHtml(log.details) + '</div>';
                    }
                    
                    term.insertBefore(line, term.firstChild);
                }
            }

            Array.from(term.children).forEach(child => {
                if (child.id && !activeIds.has(child.id)) {
                    child.remove();
                }
            });
        }

        function toggleTheme() {
            const isDark = document.documentElement.classList.toggle('dark');
            localStorage.setItem('ottergate_theme', isDark ? 'dark' : 'light');
        }

        function selectColor(color) {
            document.documentElement.setAttribute('data-color', color);
            localStorage.setItem('ottergate_color', color);
            
            document.querySelectorAll('.color-dot').forEach(dot => {
                dot.classList.remove('active');
                if (dot.classList.contains('dot-' + color)) {
                    dot.classList.add('active');
                }
            });
        }

        const savedTheme = localStorage.getItem('ottergate_theme') || 'dark';
        if (savedTheme === 'dark') {
            document.documentElement.classList.add('dark');
        } else {
            document.documentElement.classList.remove('dark');
        }

        const savedColor = localStorage.getItem('ottergate_color') || 'blue';
        selectColor(savedColor);

        let cfgViewMode = 'visual';
        let autosaveActive = true;
        let autosaveDebounceTimer = null;

        function setCfgViewMode(mode) {
            cfgViewMode = mode;
            document.getElementById('btnCfgModeVisual').className = 'btn-ghost' + (mode === 'visual' ? ' active' : '');
            document.getElementById('btnCfgModeRaw').className = 'btn-ghost' + (mode === 'raw' ? ' active' : '');
            document.getElementById('cfgVisualView').style.display = (mode === 'visual' ? 'flex' : 'none');
            document.getElementById('cfgRawView').style.display = (mode === 'raw' ? 'flex' : 'none');
            if (mode === 'visual' && serverConfig) {
                renderVisualConfig(serverConfig);
            } else if (mode === 'raw' && serverConfig) {
                document.getElementById('cfgRawJsonTextarea').value = JSON.stringify(serverConfig, null, 4);
            }
        }

        function toggleAutosave(enabled) {
            autosaveActive = enabled;
            const badge = document.getElementById('autosaveStatusBadge');
            if (!enabled) {
                if (autosaveDebounceTimer) clearTimeout(autosaveDebounceTimer);
                badge.innerText = '● autosave: off';
                badge.style.color = 'var(--text-muted)';
            } else {
                badge.innerText = '✓ autosave: ready';
                badge.style.color = '#10b981';
            }
        }

        function triggerAutosave() {
            if (!autosaveActive) return;
            const badge = document.getElementById('autosaveStatusBadge');
            badge.innerText = '● pending...';
            badge.style.color = '#f59e0b';
            if (autosaveDebounceTimer) clearTimeout(autosaveDebounceTimer);
            autosaveDebounceTimer = setTimeout(() => {
                persistConfiguration(true);
            }, 3000);
        }

        function saveAndSyncConfig(rerenderVisual = false) {
            document.getElementById('cfgRawJsonTextarea').value = JSON.stringify(serverConfig, null, 4);
            if (rerenderVisual) {
                renderVisualHosts();
            }
            triggerAutosave();
        }

        let lastPersistedJson = '';

        async function renderConfigTab() {
            try {
                if (!serverConfig) {
                    const cfgResp = await fetch('/api/v1/config', { headers: getAuthHeaders() });
                    if (cfgResp.ok) {
                        serverConfig = await cfgResp.json();
                        lastPersistedJson = JSON.stringify(serverConfig);
                    } else {
                        return;
                    }
                } else if (!lastPersistedJson) {
                    lastPersistedJson = JSON.stringify(serverConfig);
                }
                updateProfileScopeDropdown();
                document.getElementById('cfgRawJsonTextarea').value = JSON.stringify(serverConfig, null, 4);
                switchConfigProfileScope(currentCfgScope);
            } catch (err) {
                console.error("renderConfigTab exception:", err);
            }
        }

        async function resetRawJsonConfig() {
            serverConfig = null;
            await renderConfigTab();
            const badge = document.getElementById('autosaveStatusBadge');
            badge.innerText = '✓ reloaded';
            badge.style.color = '#10b981';
        }

        let currentCfgScope = '__global__';

        function sanitizeIpForFilename(ipStr) {
            return (ipStr || '').trim().replace(/\./g, '').replace(/:/g, '').replace(/\//g, '-');
        }

        function formatClientConfigFilename(clientName, clientIP) {
            let cleanName = (clientName || 'client').toLowerCase().trim().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
            if (!cleanName) cleanName = 'client';
            let cleanIP = sanitizeIpForFilename(clientIP);
            if (!cleanIP) cleanIP = 'default';
            return cleanName + '-' + cleanIP + '.json';
        }

        function getActiveFirewall() {
            if (currentCfgScope !== '__global__') {
                if (!serverConfig) serverConfig = {};
                if (!serverConfig.clients) serverConfig.clients = {};
                if (!serverConfig.clients[currentCfgScope]) serverConfig.clients[currentCfgScope] = {};
                if (!serverConfig.clients[currentCfgScope].firewall) serverConfig.clients[currentCfgScope].firewall = {};
                return serverConfig.clients[currentCfgScope].firewall;
            }
            if (!serverConfig) serverConfig = {};
            if (!serverConfig.firewall) serverConfig.firewall = {};
            return serverConfig.firewall;
        }

        function getActiveHosts() {
            if (currentCfgScope !== '__global__') {
                if (!serverConfig) serverConfig = {};
                if (!serverConfig.clients) serverConfig.clients = {};
                if (!serverConfig.clients[currentCfgScope]) serverConfig.clients[currentCfgScope] = {};
                if (!serverConfig.clients[currentCfgScope].hosts) serverConfig.clients[currentCfgScope].hosts = {};
                return serverConfig.clients[currentCfgScope].hosts;
            }
            if (!serverConfig) serverConfig = {};
            if (!serverConfig.hosts) serverConfig.hosts = {};
            return serverConfig.hosts;
        }

        function updateProfileScopeDropdown() {
            const sel = document.getElementById('cfgProfileScope');
            if (!sel) return;
            const prevVal = currentCfgScope;
            sel.innerHTML = '<option value="__global__">🌐 Global Gateway (Base Config)</option>';

            const clientsMap = serverConfig?.clients || {};
            const clientKeys = Object.keys(clientsMap);

            clientKeys.forEach(k => {
                const c = clientsMap[k];
                const opt = document.createElement('option');
                opt.value = k;
                const cName = c.name || k;
                const cIp = c.ip || k;
                const fileName = formatClientConfigFilename(cName, cIp);
                opt.innerText = '👤 ' + cName + ' [' + cIp + '] (' + fileName + ')';
                sel.appendChild(opt);
            });

            if (discoveredClients) {
                Object.keys(discoveredClients).forEach(ip => {
                    if (!clientsMap[ip] && !clientKeys.some(k => clientsMap[k]?.ip === ip)) {
                        const name = discoveredClients[ip];
                        const opt = document.createElement('option');
                        opt.value = ip;
                        opt.innerText = '👤 ' + name + ' [' + ip + '] (detected)';
                        sel.appendChild(opt);
                    }
                });
            }

            sel.value = prevVal;
            if (!sel.value) sel.value = '__global__';
        }

        function switchConfigProfileScope(scope) {
            currentCfgScope = scope;
            const banner = document.getElementById('clientProfileBanner');
            if (scope === '__global__') {
                if (banner) banner.style.display = 'none';
                renderVisualConfig(serverConfig);
            } else {
                if (banner) banner.style.display = 'flex';
                loadClientProfileIntoUi(scope);
            }
        }

        function loadClientProfileIntoUi(clientKey) {
            if (!serverConfig) serverConfig = {};
            if (!serverConfig.clients) serverConfig.clients = {};

            let client = serverConfig.clients[clientKey];
            if (!client) {
                const guessedName = (discoveredClients && discoveredClients[clientKey]) || 'client';
                client = {
                    name: guessedName,
                    ip: clientKey,
                    headers: {},
                    hosts: {},
                    firewall: {
                        allowlist_domains: [],
                        blocklist_domains: [],
                        allowlist_ips: [],
                        blocklist_ips: []
                    }
                };
                serverConfig.clients[clientKey] = client;
            }

            document.getElementById('cp_clientName').value = client.name || '';
            document.getElementById('cp_clientIp').value = client.ip || clientKey;
            updateClientFilenamePreview();
            renderClientHeadersChips();
            renderAllChips();
            renderVisualHosts();
        }

        function updateClientFilenamePreview() {
            const name = document.getElementById('cp_clientName')?.value || '';
            const ip = document.getElementById('cp_clientIp')?.value || '';
            const fname = formatClientConfigFilename(name, ip);
            const badge = document.getElementById('cp_fileBadge');
            const autoText = document.getElementById('cp_autoFilenameText');
            if (badge) badge.innerText = fname;
            if (autoText) autoText.innerText = fname;
        }

        function onClientIdentityChanged() {
            updateClientFilenamePreview();
            const name = document.getElementById('cp_clientName').value;
            const ip = document.getElementById('cp_clientIp').value;

            if (currentCfgScope !== '__global__' && serverConfig?.clients?.[currentCfgScope]) {
                serverConfig.clients[currentCfgScope].name = name;
                serverConfig.clients[currentCfgScope].ip = ip;
                const cleanNewIp = (ip || '').trim();
                if (cleanNewIp && cleanNewIp !== currentCfgScope) {
                    serverConfig.clients[cleanNewIp] = serverConfig.clients[currentCfgScope];
                    delete serverConfig.clients[currentCfgScope];
                    currentCfgScope = cleanNewIp;
                    updateProfileScopeDropdown();
                }
                saveAndSyncConfig(false);
            }
        }

        function renderClientHeadersChips() {
            const container = document.getElementById('cp_clientHeadersContainer');
            if (!container) return;
            container.innerHTML = '';
            const client = (currentCfgScope !== '__global__') ? serverConfig?.clients?.[currentCfgScope] : null;
            const hdrs = client?.headers || {};
            const keys = Object.keys(hdrs);
            if (keys.length === 0) {
                container.innerHTML = '<span style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono); padding: 4px;">No client-specific headers configured</span>';
                return;
            }
            keys.forEach(k => {
                const chip = document.createElement('span');
                chip.className = 'chip';
                chip.innerHTML = '<strong>' + escapeHtml(k) + ':</strong> <span>' + escapeHtml(hdrs[k]) + '</span><span class="chip-del" onclick="deleteClientHeader(\'' + encodeAttr(k) + '\')">&times;</span>';
                container.appendChild(chip);
            });
        }

        function addClientHeader() {
            const kEl = document.getElementById('cp_new_hdr_key');
            const vEl = document.getElementById('cp_new_hdr_val');
            if (!kEl || !vEl || !kEl.value.trim()) return;
            const k = kEl.value.trim();
            const v = vEl.value.trim();

            if (currentCfgScope === '__global__') return;
            if (!serverConfig.clients[currentCfgScope]) return;
            if (!serverConfig.clients[currentCfgScope].headers) {
                serverConfig.clients[currentCfgScope].headers = {};
            }
            serverConfig.clients[currentCfgScope].headers[k] = v;
            kEl.value = '';
            vEl.value = '';
            renderClientHeadersChips();
            saveAndSyncConfig(false);
        }

        function deleteClientHeader(hk) {
            if (currentCfgScope === '__global__') return;
            if (!serverConfig?.clients?.[currentCfgScope]?.headers) return;
            delete serverConfig.clients[currentCfgScope].headers[hk];
            renderClientHeadersChips();
            saveAndSyncConfig(false);
        }

        function promptAddClientProfile() {
            const ip = prompt("Enter client IP address or CIDR subnet (e.g. 172.20.0.102):");
            if (!ip || !ip.trim()) return;
            const cleanIp = ip.trim();
            if (!serverConfig) serverConfig = {};
            if (!serverConfig.clients) serverConfig.clients = {};
            if (!serverConfig.clients[cleanIp]) {
                serverConfig.clients[cleanIp] = {
                    name: 'client',
                    ip: cleanIp,
                    headers: {},
                    hosts: {},
                    firewall: {
                        allowlist_domains: [],
                        blocklist_domains: [],
                        allowlist_ips: [],
                        blocklist_ips: []
                    }
                };
            }
            updateProfileScopeDropdown();
            document.getElementById('cfgProfileScope').value = cleanIp;
            switchConfigProfileScope(cleanIp);
            saveAndSyncConfig(false);
        }

        function deleteCurrentClientProfile() {
            if (currentCfgScope === '__global__') return;
            if (confirm("Delete client profile for " + currentCfgScope + "? (Reverts to base global config)")) {
                delete serverConfig.clients[currentCfgScope];
                currentCfgScope = '__global__';
                updateProfileScopeDropdown();
                switchConfigProfileScope('__global__');
                saveAndSyncConfig(false);
            }
        }

        function updateIpv6Ui(isEnabled) {
            const btn = document.getElementById('vf_enableIpv6Btn');
            const dot = document.getElementById('vf_enableIpv6Dot');
            const txt = document.getElementById('vf_enableIpv6Text');

            const color = isEnabled ? '#10b981' : 'var(--destructive)';
            const label = isEnabled ? 'enabled' : 'disabled';
            const pressed = isEnabled ? 'true' : 'false';

            if (btn) btn.setAttribute('aria-pressed', pressed);
            if (dot) dot.style.background = color;
            if (txt) {
                txt.style.color = color;
                txt.innerText = label;
            }
        }

        function toggleIpv6Setting() {
            if (!serverConfig) serverConfig = {};
            const currentlyEnabled = (serverConfig.enableIpv6 !== false);
            const newState = !currentlyEnabled;
            serverConfig.enableIpv6 = newState;
            updateIpv6Ui(newState);
            saveAndSyncConfig(false);
        }

        function renderVisualConfig(cfg) {
            if (!cfg) return;
            updateIpv6Ui(cfg.enableIpv6 !== false);
            document.getElementById('vf_port').value = cfg.port ?? 53;
            document.getElementById('vf_fallbackDns').value = cfg.fallbackDns || '';
            document.getElementById('vf_httpPort').value = cfg.httpPort ?? 80;
            document.getElementById('vf_httpsPort').value = cfg.httpsPort ?? 443;
            document.getElementById('vf_dotPort').value = cfg.dotPort ?? '';
            document.getElementById('vf_dohPort').value = cfg.dohPort ?? '';
            document.getElementById('vf_upstreamHttpProxy').value = cfg.upstreamHttpProxy || '';
            document.getElementById('vf_upstreamHttpsProxy').value = cfg.upstreamHttpsProxy || '';
            document.getElementById('vf_upstreamNoProxy').value = cfg.upstreamNoProxy || '';

            document.getElementById('vf_maxTcpConnections').value = cfg.maxTcpConnections ?? 1000;
            document.getElementById('vf_tcpIdleTimeoutMs').value = cfg.tcpIdleTimeoutMs ?? 0;
            document.getElementById('vf_rateLimitMaxRequests').value = cfg.rateLimitMaxRequests ?? 200;
            document.getElementById('vf_rateLimitWindowMs').value = cfg.rateLimitWindowMs ?? 1000;
            document.getElementById('vf_dnsCacheMaxSize').value = cfg.dnsCacheMaxSize ?? 1024;
            document.getElementById('vf_dnsCacheTtlMs').value = cfg.dnsCacheTtlMs ?? 300000;

            const fw = cfg.firewall || {};
            document.getElementById('vf_defaultPolicy').value = fw.defaultPolicy || 'deny';
            renderAllChips();
            renderVisualHosts();
        }

        function renderAllChips() {
            const fw = serverConfig?.firewall || {};
            renderChips('allowlist_domains', fw.allowlist_domains || []);
            renderChips('blocklist_domains', fw.blocklist_domains || []);
            renderChips('allowlist_ips', fw.allowlist_ips || []);
            renderChips('blocklist_ips', fw.blocklist_ips || []);
            renderChips('allowlist_ranges', fw.allowlist_ranges || []);
            renderChips('blocklist_ranges', fw.blocklist_ranges || []);
        }

        function renderChips(cat, items) {
            const el = document.getElementById('vf_chips_' + cat);
            if (!el) return;
            el.innerHTML = '';
            items.forEach((item, idx) => {
                const chip = document.createElement('span');
                chip.className = 'chip';
                chip.innerHTML = '<span>' + escapeHtml(item) + '</span><span class="chip-del" onclick="removeChipItem(\'' + cat + '\', ' + idx + ')">&times;</span>';
                el.appendChild(chip);
            });
        }

        function addChipItem(cat) {
            const inp = document.getElementById('input_add_' + cat);
            if (!inp || !inp.value.trim()) return;
            const val = inp.value.trim();
            if (!serverConfig) serverConfig = {};
            if (!serverConfig.firewall) serverConfig.firewall = {};
            if (!serverConfig.firewall[cat]) serverConfig.firewall[cat] = [];
            if (!serverConfig.firewall[cat].includes(val)) {
                serverConfig.firewall[cat].push(val);
                inp.value = '';
                renderChips(cat, serverConfig.firewall[cat]);
                saveAndSyncConfig();
            }
        }

        function removeChipItem(cat, idx) {
            if (!serverConfig?.firewall?.[cat]) return;
            serverConfig.firewall[cat].splice(idx, 1);
            renderChips(cat, serverConfig.firewall[cat]);
            saveAndSyncConfig();
        }

        function encodeAttr(str) {
            if (!str) return '';
            return encodeURIComponent(str).replace(/'/g, "%27");
        }

        function renderVisualHosts() {
            const container = document.getElementById('visualHostsContainer');
            if (!container) return;
            container.innerHTML = '';
            const hosts = getActiveHosts();

            Object.entries(hosts).forEach(([hostKey, hostCfg]) => {
                const card = document.createElement('div');
                card.className = 'host-card';
                card.id = 'hostCard_' + hashCode(hostKey);

                const records = hostCfg.records || [];
                const hp = hostCfg.http_proxy || { enabled: false, upstream: '', headers: {}, url_rules: [] };
                const tp = hostCfg.tls_proxy || { targetIp: '', targetPort: 0 };
                const red = hostCfg.redirect || { enabled: false, code: 301, target: '' };
                const encH = encodeAttr(hostKey);

                let recordsRows = '';
                records.forEach((r, rIdx) => {
                    const val = r.address || r.target || (r.data ? r.data.join(', ') : '') || r.exchange || '';
                    recordsRows += 
                        '<tr>' +
                            '<td style="padding: 4px 8px; font-family: var(--font-mono); font-size: 11px;">' + escapeHtml(r.type) + '</td>' +
                            '<td style="padding: 4px 8px; font-family: var(--font-mono); font-size: 11px;">' + escapeHtml(val) + '</td>' +
                            '<td style="padding: 4px 8px; text-align: right;"><button class="btn-danger" style="height: 1.4rem; padding: 0 6px;" onclick="deleteVisualRecord(decodeURIComponent(\'' + encH + '\'), ' + rIdx + ')">&times;</button></td>' +
                        '</tr>';
                });

                let headersRows = '';
                const headers = hp.headers || {};
                Object.entries(headers).forEach(([k, v]) => {
                    const encK = encodeAttr(k);
                    headersRows +=
                        '<tr>' +
                            '<td style="padding: 4px 8px; font-family: var(--font-mono); font-size: 11px; font-weight: 600;">' + escapeHtml(k) + '</td>' +
                            '<td style="padding: 4px 8px; font-family: var(--font-mono); font-size: 11px;">' + escapeHtml(v) + '</td>' +
                            '<td style="padding: 4px 8px; text-align: right;"><button class="btn-danger" style="height: 1.4rem; padding: 0 6px;" onclick="deleteVisualHeader(decodeURIComponent(\'' + encH + '\'), decodeURIComponent(\'' + encK + '\'))">&times;</button></td>' +
                        '</tr>';
                });

                let urlRulesHtml = '';
                const urlRules = hp.url_rules || [];
                urlRules.forEach((rule, ruleIdx) => {
                    let ruleHeadersRows = '';
                    Object.entries(rule.headers || {}).forEach(([rk, rv]) => {
                        const encRk = encodeAttr(rk);
                        ruleHeadersRows += 
                            '<tr>' +
                                '<td style="padding: 3px 6px; font-family: var(--font-mono); font-size: 11px; font-weight: 600;">' + escapeHtml(rk) + '</td>' +
                                '<td style="padding: 3px 6px; font-family: var(--font-mono); font-size: 11px;">' + escapeHtml(rv) + '</td>' +
                                '<td style="padding: 3px 6px; text-align: right;"><button class="btn-danger" style="height: 1.3rem; padding: 0 5px;" onclick="deleteVisualUrlHeader(decodeURIComponent(\'' + encH + '\'), ' + ruleIdx + ', decodeURIComponent(\'' + encRk + '\'))">&times;</button></td>' +
                            '</tr>';
                    });

                    urlRulesHtml += 
                        '<div class="url-rule-card">' +
                            '<div style="display: flex; justify-content: space-between; align-items: center;">' +
                                '<div style="display: flex; gap: 8px; align-items: center; flex: 1;">' +
                                    '<span style="font-size: 11px; font-weight: 600; color: var(--primary); font-family: var(--font-mono);">URL Path:</span>' +
                                    '<input type="text" class="input-field" style="width: 180px; height: 1.6rem; font-family: var(--font-mono); font-size: 11px;" value="' + escapeHtml(rule.path || '') + '" onchange="updateUrlRulePath(decodeURIComponent(\'' + encH + '\'), ' + ruleIdx + ', this.value)" placeholder="/v1/chat">' +
                                    '<input type="text" class="input-field" style="flex: 1; height: 1.6rem; font-family: var(--font-mono); font-size: 11px;" value="' + escapeHtml(rule.upstream || '') + '" onchange="updateUrlRuleUpstream(decodeURIComponent(\'' + encH + '\'), ' + ruleIdx + ', this.value)" placeholder="optional URL upstream">' +
                                '</div>' +
                                '<button class="btn-danger" style="height: 1.5rem; margin-left: 8px;" onclick="deleteVisualUrlRule(decodeURIComponent(\'' + encH + '\'), ' + ruleIdx + ')">remove rule</button>' +
                            '</div>' +
                            '<div style="margin-top: 6px;">' +
                                '<table style="width: 100%; border-collapse: collapse; margin-bottom: 6px;">' +
                                    '<thead><tr style="border-bottom: 1px solid var(--border-color); text-align: left; font-size: 10px; color: var(--text-muted);"><th style="padding: 2px 6px;">header name</th><th style="padding: 2px 6px;">injected value</th><th style="width: 40px;"></th></tr></thead>' +
                                    '<tbody>' + ruleHeadersRows + '</tbody>' +
                                '</table>' +
                                '<div style="display: flex; gap: 6px;">' +
                                    '<input type="text" class="input-field" id="new_url_hdr_k_' + hashCode(hostKey) + '_' + ruleIdx + '" placeholder="header name (e.g. Authorization)" style="height: 1.6rem; font-size: 11px;">' +
                                    '<input type="text" class="input-field" id="new_url_hdr_v_' + hashCode(hostKey) + '_' + ruleIdx + '" placeholder="header value" style="height: 1.6rem; font-size: 11px;">' +
                                    '<button class="btn-secondary" style="height: 1.6rem; padding: 0 8px; font-size: 10px;" onclick="addVisualUrlHeader(decodeURIComponent(\'' + encH + '\'), ' + ruleIdx + ')">+ add</button>' +
                                '</div>' +
                            '</div>' +
                        '</div>';
                });

                card.innerHTML = 
                    '<div class="host-card-header">' +
                        '<div style="display: flex; align-items: center; gap: 8px;">' +
                            '<strong style="font-family: var(--font-mono); font-size: 13px; color: var(--primary);">' + escapeHtml(hostKey) + '</strong>' +
                        '</div>' +
                        '<button class="btn-danger" style="height: 1.6rem;" onclick="deleteVisualHost(decodeURIComponent(\'' + encH + '\'))">delete host</button>' +
                    '</div>' +
                    '<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px;">' +
                        '<div>' +
                            '<div style="font-size: 11px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase;">DNS Records</div>' +
                            '<table style="width: 100%; border-collapse: collapse; border: 1px solid var(--border-color); border-radius: var(--radius); margin-bottom: 8px;">' +
                                '<thead><tr style="background: var(--bg-muted); border-bottom: 1px solid var(--border-color); text-align: left; font-size: 10px; color: var(--text-muted);"><th style="padding: 4px 8px;">type</th><th style="padding: 4px 8px;">address / target</th><th style="width: 30px;"></th></tr></thead>' +
                                '<tbody>' + (recordsRows || '<tr><td colspan="3" style="padding: 8px; font-size: 11px; color: var(--text-muted); text-align: center;">no records configured</td></tr>') + '</tbody>' +
                            '</table>' +
                            '<div style="display: flex; gap: 6px; margin-bottom: 14px;">' +
                                '<select class="input-field" id="new_rec_type_' + hashCode(hostKey) + '" style="width: 80px; height: 1.8rem; font-size: 11px;">' +
                                    '<option value="A">A</option><option value="AAAA">AAAA</option><option value="TXT">TXT</option><option value="CNAME">CNAME</option><option value="MX">MX</option><option value="SRV">SRV</option>' +
                                '</select>' +
                                '<input type="text" class="input-field" id="new_rec_val_' + hashCode(hostKey) + '" placeholder="ip or target" style="height: 1.8rem; font-size: 11px; flex: 1;">' +
                                '<button class="btn-secondary" style="height: 1.8rem; padding: 0 8px; font-size: 11px;" onclick="addVisualRecord(decodeURIComponent(\'' + encH + '\'))">+ record</button>' +
                            '</div>' +
                            '<div style="font-size: 11px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px; text-transform: uppercase;">TLS SNI Proxy & HTTP Redirect</div>' +
                            '<div style="display: flex; flex-direction: column; gap: 8px; padding: 10px; border: 1px solid var(--border-color); border-radius: var(--radius); background: var(--bg-base);">' +
                                '<div style="display: flex; gap: 8px; align-items: center;">' +
                                    '<span style="font-size: 11px; font-family: var(--font-mono); width: 80px;">tls_proxy:</span>' +
                                    '<input type="text" class="input-field" style="flex: 1; height: 1.6rem; font-size: 11px;" value="' + escapeHtml(tp.targetIp || '') + '" onchange="updateHostTlsProxy(decodeURIComponent(\'' + encH + '\'), \'targetIp\', this.value)" placeholder="Target IP (e.g. 172.21.0.100)">' +
                                    '<input type="number" class="input-field" style="width: 70px; height: 1.6rem; font-size: 11px;" value="' + (tp.targetPort || '') + '" onchange="updateHostTlsProxy(decodeURIComponent(\'' + encH + '\'), \'targetPort\', this.value)" placeholder="Port">' +
                                '</div>' +
                                '<div style="display: flex; gap: 8px; align-items: center;">' +
                                    '<span style="font-size: 11px; font-family: var(--font-mono); width: 80px;">redirect:</span>' +
                                    '<select class="input-field" style="width: 80px; height: 1.6rem; font-size: 11px;" onchange="updateHostRedirect(decodeURIComponent(\'' + encH + '\'), \'code\', this.value)">' +
                                        '<option value="301"' + (red.code === 301 ? ' selected' : '') + '>301 Perm</option>' +
                                        '<option value="302"' + (red.code === 302 ? ' selected' : '') + '>302 Found</option>' +
                                    '</select>' +
                                    '<input type="text" class="input-field" style="flex: 1; height: 1.6rem; font-size: 11px;" value="' + escapeHtml(red.target || '') + '" onchange="updateHostRedirect(decodeURIComponent(\'' + encH + '\'), \'target\', this.value)" placeholder="Target URL">' +
                                    '<label style="display: flex; align-items: center; gap: 4px; font-size: 11px;"><input type="checkbox" ' + (red.enabled ? 'checked' : '') + ' onchange="updateHostRedirect(decodeURIComponent(\'' + encH + '\'), \'enabled\', this.checked)"> on</label>' +
                                '</div>' +
                            '</div>' +
                        '</div>' +

                        '<div>' +
                            '<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">' +
                                '<span style="font-size: 11px; font-weight: 600; color: var(--text-muted); text-transform: uppercase;">L7 HTTP Reverse Proxy</span>' +
                                '<label style="display: flex; align-items: center; gap: 4px; font-size: 11px; cursor: pointer;"><input type="checkbox" ' + (hp.enabled ? 'checked' : '') + ' onchange="updateHostHttpProxy(decodeURIComponent(\'' + encH + '\'), \'enabled\', this.checked)"> enabled</label>' +
                            '</div>' +
                            '<div style="display: flex; gap: 8px; margin-bottom: 8px;">' +
                                '<input type="text" class="input-field" style="flex: 1; height: 1.8rem; font-size: 11px;" value="' + escapeHtml(hp.upstream || '') + '" onchange="updateHostHttpProxy(decodeURIComponent(\'' + encH + '\'), \'upstream\', this.value)" placeholder="Upstream URL (e.g. https://api.openai.com)">' +
                            '</div>' +
                            '<div style="font-size: 11px; font-weight: 600; color: var(--text-muted); margin-bottom: 4px; font-family: var(--font-mono);">Host Request Headers</div>' +
                            '<table style="width: 100%; border-collapse: collapse; border: 1px solid var(--border-color); border-radius: var(--radius); margin-bottom: 6px;">' +
                                '<thead><tr style="background: var(--bg-muted); border-bottom: 1px solid var(--border-color); text-align: left; font-size: 10px; color: var(--text-muted);"><th style="padding: 3px 6px;">header name</th><th style="padding: 3px 6px;">header value</th><th style="width: 30px;"></th></tr></thead>' +
                                '<tbody>' + (headersRows || '<tr><td colspan="3" style="padding: 6px; font-size: 11px; color: var(--text-muted); text-align: center;">no headers</td></tr>') + '</tbody>' +
                            '</table>' +
                            '<div style="display: flex; gap: 6px; margin-bottom: 12px;">' +
                                '<input type="text" class="input-field" id="new_hdr_k_' + hashCode(hostKey) + '" placeholder="header name" style="height: 1.6rem; font-size: 11px;">' +
                                '<input type="text" class="input-field" id="new_hdr_v_' + hashCode(hostKey) + '" placeholder="value" style="height: 1.6rem; font-size: 11px;">' +
                                '<button class="btn-secondary" style="height: 1.6rem; padding: 0 8px; font-size: 10px;" onclick="addVisualHeader(decodeURIComponent(\'' + encH + '\'))">+ header</button>' +
                            '</div>' +

                            '<div style="border-top: 1px solid var(--border-color); padding-top: 8px;">' +
                                '<div style="display: flex; justify-content: space-between; align-items: center;">' +
                                    '<span style="font-size: 11px; font-weight: 600; color: var(--primary); text-transform: uppercase;">URL Header Injection Rules</span>' +
                                    '<button class="btn-secondary" style="height: 1.5rem; padding: 0 6px; font-size: 10px;" onclick="addVisualUrlRule(decodeURIComponent(\'' + encH + '\'))">+ add url rule</button>' +
                                '</div>' +
                                (urlRulesHtml || '<div style="font-size: 11px; color: var(--text-muted); margin-top: 6px; font-style: italic;">no url-specific rules configured</div>') +
                            '</div>' +
                        '</div>' +
                    '</div>';

                container.appendChild(card);
            });
        }

        function addVisualHost() {
            const hostName = prompt("Enter domain name for new host (e.g. my-api.loop or *):");
            if (!hostName || !hostName.trim()) return;
            const h = hostName.trim();
            const hosts = getActiveHosts();
            if (hosts[h]) {
                alert("Host already exists: " + h);
                return;
            }
            hosts[h] = {
                records: [{ type: "A", address: "172.20.0.53" }],
                http_proxy: { enabled: true, upstream: "https://api.openai.com", headers: {} }
            };
            saveAndSyncConfig(true);
        }

        function deleteVisualHost(hostKey) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]) return;
            if (confirm("Delete host " + hostKey + "?")) {
                delete hosts[hostKey];
                saveAndSyncConfig(true);
            }
        }

        function addVisualRecord(hostKey) {
            const typeEl = document.getElementById('new_rec_type_' + hashCode(hostKey));
            const valEl = document.getElementById('new_rec_val_' + hashCode(hostKey));
            if (!valEl || !valEl.value.trim()) return;
            const rType = typeEl.value;
            const rVal = valEl.value.trim();

            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]) return;
            if (!hosts[hostKey].records) hosts[hostKey].records = [];
            
            // Deduplicate: prevent adding identical DNS records
            const isDup = hosts[hostKey].records.some(r => {
                if (r.type !== rType) return false;
                if ((rType === 'A' || rType === 'AAAA') && r.address === rVal) return true;
                if (rType === 'TXT' && r.data && r.data.includes(rVal)) return true;
                if ((rType === 'CNAME' || rType === 'MX' || rType === 'NS') && r.target === rVal) return true;
                return false;
            });
            if (isDup) {
                alert("Duplicate record already exists for " + hostKey);
                return;
            }

            const newRec = { type: rType };
            if (rType === 'A' || rType === 'AAAA') newRec.address = rVal;
            else if (rType === 'TXT') newRec.data = [rVal];
            else newRec.target = rVal;

            hosts[hostKey].records.push(newRec);
            valEl.value = '';
            saveAndSyncConfig(true);
        }

        function deleteVisualRecord(hostKey, idx) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]?.records) return;
            hosts[hostKey].records.splice(idx, 1);
            saveAndSyncConfig(true);
        }

        function updateHostHttpProxy(hostKey, field, val) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]) return;
            if (!hosts[hostKey].http_proxy) {
                hosts[hostKey].http_proxy = { enabled: false, upstream: '' };
            }
            hosts[hostKey].http_proxy[field] = val;
            saveAndSyncConfig();
        }

        function addVisualHeader(hostKey) {
            const kEl = document.getElementById('new_hdr_k_' + hashCode(hostKey));
            const vEl = document.getElementById('new_hdr_v_' + hashCode(hostKey));
            if (!kEl || !vEl || !kEl.value.trim()) return;
            const hk = kEl.value.trim();
            const hv = vEl.value.trim();

            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]) return;
            if (!hosts[hostKey].http_proxy) hosts[hostKey].http_proxy = { enabled: true };
            if (!hosts[hostKey].http_proxy.headers) hosts[hostKey].http_proxy.headers = {};

            hosts[hostKey].http_proxy.headers[hk] = hv;
            kEl.value = '';
            vEl.value = '';
            saveAndSyncConfig(true);
        }

        function deleteVisualHeader(hostKey, hk) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]?.http_proxy?.headers) return;
            delete hosts[hostKey].http_proxy.headers[hk];
            saveAndSyncConfig(true);
        }

        function addVisualUrlRule(hostKey) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]) return;
            if (!hosts[hostKey].http_proxy) hosts[hostKey].http_proxy = { enabled: true };
            if (!hosts[hostKey].http_proxy.url_rules) hosts[hostKey].http_proxy.url_rules = [];

            hosts[hostKey].http_proxy.url_rules.push({
                path: '/v1/chat',
                headers: { 'Authorization': 'Bearer sk-sample' }
            });
            saveAndSyncConfig(true);
        }

        function deleteVisualUrlRule(hostKey, idx) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]?.http_proxy?.url_rules) return;
            hosts[hostKey].http_proxy.url_rules.splice(idx, 1);
            saveAndSyncConfig(true);
        }

        function updateUrlRulePath(hostKey, idx, val) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]?.http_proxy?.url_rules?.[idx]) return;
            hosts[hostKey].http_proxy.url_rules[idx].path = val;
            saveAndSyncConfig();
        }

        function updateUrlRuleUpstream(hostKey, idx, val) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]?.http_proxy?.url_rules?.[idx]) return;
            hosts[hostKey].http_proxy.url_rules[idx].upstream = val;
            saveAndSyncConfig();
        }

        function addVisualUrlHeader(hostKey, ruleIdx) {
            const kEl = document.getElementById('new_url_hdr_k_' + hashCode(hostKey) + '_' + ruleIdx);
            const vEl = document.getElementById('new_url_hdr_v_' + hashCode(hostKey) + '_' + ruleIdx);
            if (!kEl || !vEl || !kEl.value.trim()) return;
            const hk = kEl.value.trim();
            const hv = vEl.value.trim();

            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]?.http_proxy?.url_rules?.[ruleIdx]) return;
            if (!hosts[hostKey].http_proxy.url_rules[ruleIdx].headers) {
                hosts[hostKey].http_proxy.url_rules[ruleIdx].headers = {};
            }
            hosts[hostKey].http_proxy.url_rules[ruleIdx].headers[hk] = hv;
            kEl.value = '';
            vEl.value = '';
            saveAndSyncConfig(true);
        }

        function deleteVisualUrlHeader(hostKey, ruleIdx, hk) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]?.http_proxy?.url_rules?.[ruleIdx]?.headers) return;
            delete hosts[hostKey].http_proxy.url_rules[ruleIdx].headers[hk];
            saveAndSyncConfig(true);
        }

        function updateHostTlsProxy(hostKey, field, val) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]) return;
            if (!hosts[hostKey].tls_proxy) {
                hosts[hostKey].tls_proxy = {};
            }
            if (field === 'targetPort') {
                hosts[hostKey].tls_proxy[field] = parseInt(val, 10) || 0;
            } else {
                hosts[hostKey].tls_proxy[field] = val;
            }
            saveAndSyncConfig();
        }

        function updateHostRedirect(hostKey, field, val) {
            const hosts = getActiveHosts();
            if (!hosts?.[hostKey]) return;
            if (!hosts[hostKey].redirect) {
                hosts[hostKey].redirect = { enabled: false, code: 301, target: '' };
            }
            if (field === 'code') {
                hosts[hostKey].redirect[field] = parseInt(val, 10) || 301;
            } else {
                hosts[hostKey].redirect[field] = val;
            }
            saveAndSyncConfig();
        }

        function syncVisualToConfig() {
            if (!serverConfig) serverConfig = {};
            if (currentCfgScope === '__global__') {
                const ipv6Btn = document.getElementById('vf_enableIpv6Btn');
                if (ipv6Btn) {
                    serverConfig.enableIpv6 = (ipv6Btn.getAttribute('aria-pressed') !== 'false');
                } else if (serverConfig.enableIpv6 === undefined) {
                    serverConfig.enableIpv6 = true;
                }
                serverConfig.port = parseInt(document.getElementById('vf_port').value, 10) || 53;
                serverConfig.fallbackDns = document.getElementById('vf_fallbackDns').value.trim();
                
                const httpPortVal = document.getElementById('vf_httpPort').value;
                serverConfig.httpPort = httpPortVal !== '' ? parseInt(httpPortVal, 10) : null;
                
                const httpsPortVal = document.getElementById('vf_httpsPort').value;
                serverConfig.httpsPort = httpsPortVal !== '' ? parseInt(httpsPortVal, 10) : null;

                const dotPortVal = document.getElementById('vf_dotPort').value;
                serverConfig.dotPort = dotPortVal !== '' ? parseInt(dotPortVal, 10) : null;

                const dohPortVal = document.getElementById('vf_dohPort').value;
                serverConfig.dohPort = dohPortVal !== '' ? parseInt(dohPortVal, 10) : null;

                serverConfig.upstreamHttpProxy = document.getElementById('vf_upstreamHttpProxy').value.trim();
                serverConfig.upstreamHttpsProxy = document.getElementById('vf_upstreamHttpsProxy').value.trim();
                serverConfig.upstreamNoProxy = document.getElementById('vf_upstreamNoProxy').value.trim();

                serverConfig.maxTcpConnections = parseInt(document.getElementById('vf_maxTcpConnections').value, 10) || 1000;
                serverConfig.tcpIdleTimeoutMs = parseInt(document.getElementById('vf_tcpIdleTimeoutMs').value, 10) || 0;
                serverConfig.rateLimitMaxRequests = parseInt(document.getElementById('vf_rateLimitMaxRequests').value, 10) || 200;
                serverConfig.rateLimitWindowMs = parseInt(document.getElementById('vf_rateLimitWindowMs').value, 10) || 1000;
                serverConfig.dnsCacheMaxSize = parseInt(document.getElementById('vf_dnsCacheMaxSize').value, 10) || 1024;
                serverConfig.dnsCacheTtlMs = parseInt(document.getElementById('vf_dnsCacheTtlMs').value, 10) || 300000;

                if (!serverConfig.firewall) serverConfig.firewall = {};
                serverConfig.firewall.defaultPolicy = document.getElementById('vf_defaultPolicy').value;
            } else {
                if (!serverConfig.clients) serverConfig.clients = {};
                if (!serverConfig.clients[currentCfgScope]) serverConfig.clients[currentCfgScope] = {};
                const c = serverConfig.clients[currentCfgScope];
                const newName = document.getElementById('cp_clientName').value.trim();
                const newIp = document.getElementById('cp_clientIp').value.trim() || currentCfgScope;
                c.name = newName;
                c.ip = newIp;
                if (!c.firewall) c.firewall = {};
                c.firewall.defaultPolicy = document.getElementById('vf_defaultPolicy').value;
            }

            saveAndSyncConfig();
        }

        function onVisualFieldChange() {
            syncVisualToConfig();
        }

        function onRawJsonInput() {
            const rawVal = document.getElementById('cfgRawJsonTextarea').value;
            try {
                const parsed = JSON.parse(rawVal);
                serverConfig = parsed;
                renderVisualConfig(serverConfig);
                triggerAutosave();
            } catch(e) {
                const badge = document.getElementById('autosaveStatusBadge');
                badge.innerText = '⚠ Invalid JSON';
                badge.style.color = 'var(--destructive)';
            }
        }

        function sha256_pure(ascii) {
            function rightRotate(value, amount) {
                return (value >>> amount) | (value << (32 - amount));
            }
            const mathPow = Math.pow;
            const maxWord = mathPow(2, 32);
            let result = '';
            const words = [];
            const asciiLength = ascii.length * 8;
            
            const hash = [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
            ];
            
            const k = [
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
            ];

            let sascii = ascii + '\x80';
            while (sascii.length % 64 !== 56) sascii += '\x00';
            
            for (let i = 0; i < sascii.length; i++) {
                words[i >> 2] |= sascii.charCodeAt(i) << (24 - (i % 4) * 8);
            }
            words[words.length] = ((asciiLength / maxWord) | 0);
            words[words.length] = (asciiLength | 0);
            
            for (let j = 0; j < words.length; j += 16) {
                const w = words.slice(j, j + 16);
                const h_temp = hash.slice(0);
                
                for (let i = 0; i < 64; i++) {
                    if (i >= 16) {
                        const w15 = w[i - 15];
                        const w2 = w[i - 2];
                        const s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
                        const s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
                        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
                    }
                    
                    const a = h_temp[0], b = h_temp[1], c = h_temp[2], d = h_temp[3];
                    const e = h_temp[4], f = h_temp[5], g = h_temp[6], h_val = h_temp[7];
                    
                    const s0_h = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
                    const maj = (a & b) ^ (a & c) ^ (b & c);
                    const t2 = (s0_h + maj) | 0;
                    const s1_h = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
                    const ch = (e & f) ^ ((~e) & g);
                    const t1 = (h_val + s1_h + ch + k[i] + (w[i] || 0)) | 0;
                    
                    h_temp.unshift((t1 + t2) | 0);
                    h_temp[4] = (h_temp[4] + t1) | 0;
                    h_temp.pop();
                }
                
                for (let i = 0; i < 8; i++) {
                    hash[i] = (hash[i] + h_temp[i]) | 0;
                }
            }
            
            for (let i = 0; i < 8; i++) {
                let val = hash[i];
                if (val < 0) val += maxWord;
                result += val.toString(16).padStart(8, '0');
            }
            return result;
        }

        async function computeSHA256(message) {
            if (window.crypto && window.crypto.subtle) {
                try {
                    const msgBuffer = new TextEncoder().encode(message);
                    const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
                    const hashArray = Array.from(new Uint8Array(hashBuffer));
                    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
                } catch (e) {
                    console.warn("Subtle crypto error, falling back to pure JS SHA-256:", e);
                }
            }
            return sha256_pure(message);
        }

        let isPersisting = false;
        let clientUsedNonces = new Set();

        async function persistConfiguration(silent = false) {
            if (isPersisting) return;

            const overlay = document.getElementById('powOverlay');
            const badge = document.getElementById('autosaveStatusBadge');

            const payloadStr = document.getElementById('cfgRawJsonTextarea').value;
            let parsed;
            try {
                parsed = JSON.parse(payloadStr);
            } catch (err) {
                if (!silent) alert("JSON SYNTAX ERROR :: " + err.message);
                if (badge) {
                    badge.innerText = '⚠ json syntax error';
                    badge.style.color = 'var(--destructive)';
                }
                return;
            }

            // Do not autosave if configuration has not changed from persisted baseline
            if (silent && lastPersistedJson && JSON.stringify(parsed) === lastPersistedJson) {
                if (badge) {
                    badge.innerText = '✓ synced';
                    badge.style.color = '#10b981';
                }
                return;
            }

            isPersisting = true;

            if (!silent && overlay) {
                overlay.style.display = 'flex';
            } else if (badge) {
                badge.innerText = '⟳ autosaving...';
                badge.style.color = 'var(--primary)';
            }

            try {
                const payloadHash = await computeSHA256(payloadStr);

                const challengeResp = await fetch('/api/v1/pow-challenge?payload_hash=' + payloadHash, {
                    headers: getAuthHeaders()
                });

                if (!challengeResp.ok) {
                    throw new Error("Failed to fetch Proof of Work challenge: " + challengeResp.statusText);
                }

                const chalData = await challengeResp.json();
                const challenge = chalData.challenge;

                let nonce = Math.floor(Math.random() * 20000);
                let found = false;
                let attempts = 0;
                
                while (!found && attempts < 2000000) {
                    if (!clientUsedNonces.has(nonce)) {
                        const testString = challenge + nonce;
                        const hashResult = sha256_pure(testString);
                        if (hashResult.substring(0, 4) === '0000') {
                            clientUsedNonces.add(nonce);
                            found = true;
                            break;
                        }
                    }
                    nonce++;
                    attempts++;
                }

                if (!found) {
                    throw new Error("Could not solve Proof of Work challenge within bounds");
                }

                const putHeaders = Object.assign({}, getAuthHeaders(), {
                    'Content-Type': 'application/json',
                    'X-Pow-Nonce': String(nonce)
                });

                const putResp = await fetch('/api/v1/config', {
                    method: 'PUT',
                    headers: putHeaders,
                    body: payloadStr
                });

                if (putResp.ok) {
                    serverConfig = parsed;
                    lastPersistedJson = JSON.stringify(serverConfig);
                    const timeStr = new Date().toLocaleTimeString();
                    if (badge) {
                        badge.innerText = '✓ synced ' + timeStr;
                        badge.style.color = '#10b981';
                    }
                    if (!silent) {
                        alert("Configuration persisted and components reloaded successfully!");
                        renderConfigTab();
                    }
                } else {
                    const errData = await putResp.json().catch(() => ({}));
                    const errMsg = errData.error || "Cryptographic constraint rejection.";
                    if (badge) {
                        badge.innerText = '⚠ save failed';
                        badge.style.color = 'var(--destructive)';
                    }
                    if (!silent) {
                        alert("PERSISTENCE FAULT :: " + errMsg);
                    }
                }
            } catch (err) {
                console.error(err);
                if (badge) {
                    badge.innerText = '⚠ deployment fault';
                    badge.style.color = 'var(--destructive)';
                }
                if (!silent) {
                    alert("DEPLOYMENT ERROR :: " + err.message);
                }
            } finally {
                isPersisting = false;
                if (!silent && overlay) {
                    overlay.style.display = 'none';
                }
            }
        }

        async function syncControlPlaneStatus() {
            try {
                const resp = await fetch('/api/v1/controlplane-status', { headers: getAuthHeaders() });
                if (resp.ok) {
                    const status = await resp.json();
                    document.getElementById('corePort').innerText = status.port;
                    document.getElementById('coreSocketPath').innerText = status.socketPath || 'None';
                    document.getElementById('coreConfigFilePath').innerText = status.configFilePath;
                    document.getElementById('coreSubscribersCount').innerText = status.subscribersCount;
                    document.getElementById('coreTlsEnabled').innerText = status.tlsEnabled ? 'SECURE TLS DUAL CHANNEL' : 'PLAINTEXT INTERCEPT';
                    document.getElementById('coreExpectedApiKeyHash').innerText = status.expectedApiKeyHash;
                    document.getElementById('coreBlindIndexSalt').innerText = status.blindIndexSalt;
                    document.getElementById('coreCurrentPoWWindow').innerText = status.currentPoWWindow;
                    document.getElementById('coreSeenNoncesCount').innerText = status.seenNoncesCount;
                }
            } catch (err) {
                console.error("Failed to sync control plane core status:", err);
            }
        }

        const savedApi = localStorage.getItem('ottergate_api_key');
        const savedDev = localStorage.getItem('ottergate_device_id');

        if (savedApi && savedDev) {
            document.getElementById('authOverlay').style.display = 'none';
            syncData();
            setInterval(syncData, 2000);
        }
    </script>
</body>
</html>`
