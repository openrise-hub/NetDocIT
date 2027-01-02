"""TCSS stylesheet for the NetDocIT interactive Textual workspace."""

from __future__ import annotations

APP_CSS = """
Screen {
    background: #0b111a;
    color: #e0e6ed;
    layers: base overlay;
}

#topbar {
    dock: top;
    height: 3;
    background: #0e1726;
    border-bottom: solid #1b2e4b;
    padding: 0 1;
    align-vertical: middle;
}

#brand-box {
    width: auto;
    height: 1;
    content-align: left middle;
    padding: 0 1 0 0;
}

#status-pill {
    width: auto;
    height: 1;
    content-align: center middle;
    padding: 0 1;
    margin: 0 1 0 0;
    background: #132238;
    color: #26ae7f;
    text-style: bold;
}

#status-pill.scanning {
    background: #271f0e;
    color: #f59e0b;
}

#status-pill.warning {
    background: #2a1215;
    color: #ef4444;
}

#topbar-spacer {
    width: 1fr;
}

#topbar-search-hint {
    width: auto;
    min-width: 10;
    height: 1;
    background: #0b111a;
    color: #94a3b8;
    border: none;
    padding: 0 2;
    margin: 0 1;
}

.compact #topbar-search-hint {
    display: none;
}

#topbar-search-hint:hover {
    background: #162235;
    color: #e0e6ed;
}

#btn-profile {
    width: auto;
    min-width: 10;
    height: 1;
    background: #132033;
    color: #94a3b8;
    border: none;
    padding: 0 1;
    margin: 0 1 0 0;
}

#btn-profile:hover {
    background: #1c2e48;
    color: #e0e6ed;
}

#btn-scan-primary {
    width: auto;
    min-width: 10;
    height: 1;
    background: #0f3a44;
    color: #2aebcb;
    border: none;
    text-style: bold;
    padding: 0 2;
}

#btn-scan-primary:hover {
    background: #15515e;
    color: #ffffff;
}

#btn-scan-primary.running {
    background: #271f0e;
    color: #f59e0b;
}

#workspace {
    height: 1fr;
}

#nav-rail {
    width: 21;
    background: #0e1726;
    border-right: solid #1b2e4b;
    padding: 1 0;
}

.compact #nav-rail {
    width: 13;
    padding: 0;
}

.nav-item {
    width: 100%;
    height: 1;
    background: transparent;
    color: #94a3b8;
    border: none;
    text-align: left;
    content-align: left middle;
    padding: 0 1;
    margin: 0 0 1 0;
}

.compact .nav-item {
    margin: 0;
}

.nav-item:hover {
    background: #162235;
    color: #e0e6ed;
}

.nav-item.active {
    background: #162235;
    color: #2aebcb;
    border-left: thick #2aebcb;
    text-style: bold;
}

#nav-spacer {
    height: 1fr;
}

#nav-meta {
    height: auto;
    padding: 1 1 0 1;
    border-top: solid #1b2e4b;
    color: #64748b;
}

.compact #nav-meta {
    display: none;
}

#main-switcher {
    width: 1fr;
    height: 1fr;
    padding: 0 1;
}

.view-root {
    height: 1fr;
    width: 1fr;
}

.telemetry-strip {
    height: 3;
    background: #0e1726;
    border: round #1b2e4b;
    padding: 0 1;
    margin: 0 0 1 0;
    align-vertical: middle;
}

.compact .telemetry-strip {
    height: 1;
    border: none;
    margin: 0 0 1 0;
}

.telemetry-text {
    width: 1fr;
    height: 1;
    content-align: left middle;
}

.budget-banner {
    height: auto;
    background: #2a1215;
    border: round #ef4444;
    color: #fca5a5;
    padding: 0 1;
    margin: 0 0 1 0;
    display: none;
}

.budget-banner.visible {
    display: block;
}

.toolbar {
    height: 1;
    margin: 0 0 1 0;
    align-vertical: middle;
}

.search-input {
    width: 1fr;
    min-width: 16;
    height: 1;
    background: #132033;
    border: none;
    color: #e0e6ed;
    padding: 0 1;
    margin: 0 1 0 0;
}

.search-input:focus {
    background: #172840;
    color: #ffffff;
}

.chip-btn {
    width: auto;
    min-width: 4;
    height: 1;
    background: #132033;
    color: #94a3b8;
    border: none;
    padding: 0 1;
    margin: 0 1 0 0;
}

.chip-btn:hover {
    background: #1b2e4b;
    color: #e0e6ed;
}

.chip-btn.active {
    background: #0f3a44;
    color: #2aebcb;
    text-style: bold;
}

.compact #chip-linux,
.compact #chip-network,
.compact #chip-appliance {
    display: none;
}

.ghost-btn {
    width: auto;
    min-width: 6;
    height: 1;
    background: #132033;
    color: #e0e6ed;
    border: none;
    padding: 0 1;
    margin: 0 1 0 0;
}

.ghost-btn:hover {
    background: #1e314d;
    color: #2aebcb;
}

.primary-btn {
    width: auto;
    min-width: 8;
    height: 1;
    background: #0f3a44;
    color: #2aebcb;
    border: none;
    text-style: bold;
    padding: 0 2;
    margin: 0 1 0 0;
}

.primary-btn:hover {
    background: #15515e;
    color: #ffffff;
}

.danger-btn {
    width: auto;
    min-width: 8;
    height: 1;
    background: #2a1215;
    color: #f87171;
    border: none;
    padding: 0 1;
}

.danger-btn:hover {
    background: #451a1f;
    color: #ffffff;
}

.split-pane {
    height: 1fr;
    width: 1fr;
}

.compact .split-pane {
    layout: vertical;
}

.table-pane {
    width: 13fr;
    height: 1fr;
    background: #0e1726;
    border: round #1b2e4b;
    margin: 0 1 0 0;
    padding: 0 1;
}

.compact .table-pane {
    width: 1fr;
    height: 1fr;
    margin: 0 0 1 0;
}

.table-pane:focus-within {
    border: round #2aebcb;
}

.inspector-pane {
    width: 8fr;
    height: 1fr;
    background: #0e1726;
    border: round #1b2e4b;
    padding: 0 1;
}

.compact .inspector-pane {
    width: 1fr;
    height: 8;
}

.inspector-scroll {
    height: 1fr;
    padding: 1 0 0 0;
}

.compact .inspector-scroll {
    padding: 0;
}

.inspector-actions {
    height: 1;
    dock: bottom;
    margin: 1 0 0 0;
}

.compact .inspector-actions {
    margin: 0;
}

DataTable {
    background: #0e1726;
    color: #e0e6ed;
    height: 1fr;
    scrollbar-size: 1 1;
    scrollbar-color: #1b2e4b;
    scrollbar-color-hover: #2aebcb;
    scrollbar-background: #0b111a;
}

DataTable > .datatable--header {
    background: #132033;
    color: #94a3b8;
    text-style: bold;
}

DataTable > .datatable--cursor {
    background: #193247;
    color: #ffffff;
    text-style: bold;
}

DataTable > .datatable--hover {
    background: #142438;
}

DataTable > .datatable--even-row {
    background: #0e1726;
}

DataTable > .datatable--odd-row {
    background: #101b2c;
}

Tree {
    background: #0e1726;
    color: #e0e6ed;
    height: 1fr;
    padding: 1 0;
    scrollbar-size: 1 1;
    scrollbar-color: #1b2e4b;
    scrollbar-color-hover: #2aebcb;
}

Tree > .tree--cursor {
    background: #193247;
    color: #ffffff;
    text-style: bold;
}

#empty-assets-box {
    height: auto;
    background: #0e1726;
    border: round #1b2e4b;
    padding: 1 2;
    margin: 0 0 1 0;
    display: none;
}

#empty-assets-box.visible {
    display: block;
}

#empty-assets-actions {
    height: 1;
    margin: 1 0 0 0;
}

#scan-pipeline-card {
    height: auto;
    background: #0e1726;
    border: round #1b2e4b;
    padding: 0 1;
    margin: 0 0 1 0;
}

#scan-top-row {
    height: 1;
    align-vertical: middle;
}

#scan-stepper {
    width: 1fr;
    height: 1;
}

#scan-progress-row {
    height: 1;
    margin: 1 0 0 0;
    align-vertical: middle;
}

#scan-progress {
    width: 1fr;
}

ProgressBar > .bar--bar {
    color: #2aebcb;
    background: #1b2e4b;
}

ProgressBar > .bar--complete {
    color: #26ae7f;
}

#scan-metrics {
    height: 1;
    margin: 1 0 0 0;
}

#log-detail-box {
    height: 4;
    background: #0e1726;
    border: round #1b2e4b;
    padding: 0 1;
    margin: 1 0 0 0;
}

#ops-actions-bar {
    height: 3;
    background: #0e1726;
    border: round #1b2e4b;
    padding: 0 1;
    margin: 0 0 1 0;
    align-vertical: middle;
}

.ops-panel {
    width: 1fr;
    height: 1fr;
    background: #0e1726;
    border: round #1b2e4b;
    padding: 1 2;
    margin: 0 1 0 0;
}

#ops-right-panel {
    margin: 0;
}

Footer {
    height: 1;
    background: #0e1726;
    color: #94a3b8;
    border: none;
}

Footer > .footer--key {
    background: #162235;
    color: #2aebcb;
    text-style: bold;
}

Footer > .footer--description {
    color: #94a3b8;
}

ModalScreen {
    align: center middle;
    background: rgba(5, 9, 15, 0.72);
}

#modal-card {
    width: 62;
    max-width: 92%;
    height: auto;
    max-height: 85%;
    background: #0e1726;
    border: round #2aebcb;
    padding: 1 2;
}

#shortcuts-card {
    width: 82;
    max-width: 94%;
    height: auto;
    max-height: 88%;
    background: #0e1726;
    border: round #2aebcb;
    padding: 1 2;
}

#modal-card Input {
    background: #132033;
    border: round #1b2e4b;
    color: #e0e6ed;
}

#modal-card Input:focus {
    border: round #2aebcb;
}

#modal-card SelectCurrent {
    background: #132033;
    border: round #1b2e4b;
    color: #e0e6ed;
}

.modal-title {
    color: #2aebcb;
    text-style: bold;
    margin: 0 0 1 0;
}

.field-label {
    color: #94a3b8;
    margin: 1 0 0 0;
}

#modal-error {
    color: #f87171;
    height: auto;
    margin: 1 0 0 0;
    display: none;
}

#modal-error.visible {
    display: block;
}

.modal-buttons {
    height: 1;
    align-horizontal: right;
    margin: 1 0 0 0;
}

.modal-buttons Button {
    margin: 0 0 0 1;
}
"""
