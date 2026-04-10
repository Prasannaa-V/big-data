"""
Unit tests for producers/log_parser.py
"""
import pytest

from producers.log_parser import (
    parse_web_log,
    parse_auth_log,
    parse_firewall_csv,
    parse_json_event,
    parse_line,
)


# ====================================================================
#  Apache / Nginx Combined Log
# ====================================================================

class TestParseWebLog:
    SAMPLE = (
        '192.168.1.5 - frank [10/Oct/2023:13:55:36 -0700] '
        '"GET /home HTTP/1.1" 200 2326 "-" "Mozilla/5.0"'
    )

    def test_basic_parse(self):
        result = parse_web_log(self.SAMPLE)
        assert result is not None
        assert result["src_ip"] == "192.168.1.5"
        assert result["http_method"] == "GET"
        assert result["endpoint"] == "/home"
        assert result["status_code"] == 200
        assert result["bytes_sent"] == 2326
        assert result["username"] == "frank"
        assert result["protocol"] == "HTTP"

    def test_login_failure_detection(self):
        line = (
            '10.0.0.1 - admin [10/Oct/2023:13:55:36 -0700] '
            '"POST /login HTTP/1.1" 401 128 "-" "curl"'
        )
        result = parse_web_log(line)
        assert result["event_type"] == "login_failure"

    def test_login_success_detection(self):
        line = (
            '10.0.0.1 - admin [10/Oct/2023:13:55:36 -0700] '
            '"POST /login HTTP/1.1" 200 512 "-" "Chrome"'
        )
        result = parse_web_log(line)
        assert result["event_type"] == "login_success"

    def test_page_access_default(self):
        result = parse_web_log(self.SAMPLE)
        assert result["event_type"] == "page_access"

    def test_dash_username_becomes_none(self):
        line = (
            '10.0.0.1 - - [10/Oct/2023:13:55:36 -0700] '
            '"GET /page HTTP/1.1" 200 100 "-" "Bot"'
        )
        result = parse_web_log(line)
        assert result["username"] is None

    def test_garbage_returns_none(self):
        assert parse_web_log("this is not a log line") is None

    def test_empty_string_returns_none(self):
        assert parse_web_log("") is None


# ====================================================================
#  Auth / sshd Log
# ====================================================================

class TestParseAuthLog:
    FAIL_LINE = (
        "Feb 28 14:22:01 server sshd[12345]: "
        "Failed password for user1 from 10.0.0.5 port 22 ssh2"
    )
    OK_LINE = (
        "Mar  1 09:00:00 server sshd[99999]: "
        "Accepted password for admin from 172.16.0.10 port 22 ssh2"
    )

    def test_failed_password(self):
        result = parse_auth_log(self.FAIL_LINE)
        assert result is not None
        assert result["event_type"] == "login_failure"
        assert result["src_ip"] == "10.0.0.5"
        assert result["dst_port"] == 22
        assert result["username"] == "user1"
        assert result["protocol"] == "SSH"

    def test_accepted_password(self):
        result = parse_auth_log(self.OK_LINE)
        assert result is not None
        assert result["event_type"] == "login_success"
        assert result["src_ip"] == "172.16.0.10"
        assert result["username"] == "admin"
        assert result["label"] == "normal"

    def test_invalid_user_failed(self):
        line = (
            "Feb 28 14:22:01 server sshd[12345]: "
            "Failed password for invalid user hacker from 10.0.0.55 port 22 ssh2"
        )
        result = parse_auth_log(line)
        assert result is not None
        assert result["username"] == "hacker"

    def test_unrelated_line_returns_none(self):
        assert parse_auth_log("cron job executed at 12:00") is None


# ====================================================================
#  Firewall CSV
# ====================================================================

class TestParseFirewallCsv:
    def test_drop_action(self):
        line = "2026-02-28T14:00:00Z,10.0.0.50,443,TCP,DROP,SYN flood"
        result = parse_firewall_csv(line)
        assert result is not None
        assert result["event_type"] == "firewall_alert"
        assert result["src_ip"] == "10.0.0.50"
        assert result["dst_port"] == 443
        assert result["protocol"] == "TCP"
        assert result["status_code"] == 403

    def test_allow_action_ids_alert(self):
        line = "2026-02-28T14:00:00Z,10.0.0.51,80,HTTP,ALLOW,scan detected"
        result = parse_firewall_csv(line)
        assert result["event_type"] == "ids_alert"
        assert result["status_code"] == 200

    def test_short_csv_returns_none(self):
        assert parse_firewall_csv("only,three,fields") is None

    def test_non_numeric_port_defaults_zero(self):
        line = "2026-02-28T14:00:00Z,1.1.1.1,bad_port,TCP,DROP"
        result = parse_firewall_csv(line)
        assert result["dst_port"] == 0


# ====================================================================
#  JSON pass-through
# ====================================================================

class TestParseJsonEvent:
    def test_valid_json(self):
        result = parse_json_event('{"src_ip": "1.2.3.4", "event_type": "login_failure"}')
        assert result["src_ip"] == "1.2.3.4"

    def test_invalid_json_returns_none(self):
        assert parse_json_event("{bad json}") is None

    def test_empty_returns_none(self):
        assert parse_json_event("") is None


# ====================================================================
#  Universal dispatcher
# ====================================================================

class TestParseLine:
    def test_auto_detects_web_log(self):
        line = (
            '192.168.1.5 - frank [10/Oct/2023:13:55:36 -0700] '
            '"GET /home HTTP/1.1" 200 2326 "-" "Mozilla/5.0"'
        )
        result = parse_line(line, "auto")
        assert result is not None
        assert result["src_ip"] == "192.168.1.5"

    def test_explicit_source_type(self):
        line = (
            "Feb 28 14:22:01 server sshd[12345]: "
            "Failed password for user1 from 10.0.0.5 port 22 ssh2"
        )
        result = parse_line(line, "auth")
        assert result is not None

    def test_unknown_source_type_returns_none(self):
        assert parse_line("something", "nonexistent_format") is None
