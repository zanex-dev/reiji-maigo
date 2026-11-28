"""Round 4 tests: Unicode & accent-folding FTS tokenizer and v3 FTS rebuild migration."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from reiji_maigo.storage.migrations import (
    CURRENT_SCHEMA_VERSION,
    apply_schema_migrations,
    get_schema_version,
)
from reiji_maigo.storage.sqlite_engine import ReijiDatabase
from reiji_maigo.storage.tokenizer import (
    build_fts_query,
    extract_single_cjk_fallback_terms,
    tokenize_for_fts,
)


class TestUnicodeTokenizer(unittest.TestCase):
    def test_korean_hangul_tokenize_and_search(self) -> None:
        text = "서버 배포 실패"
        self.assertEqual(tokenize_for_fts(text), "서버 배포 실패")
        self.assertEqual(
            tokenize_for_fts(text, include_unigrams=True),
            "서버 배포 실패 서 버 배 포 실 패",
        )
        self.assertEqual(build_fts_query(text), '"서버" AND "배포" AND "실패"')
        self.assertEqual(tokenize_for_fts("데이터베이스"), "데이 이터 터베 베이 이스")
        self.assertEqual(build_fts_query("데이터베이스"), '"데이 이터 터베 베이 이스"')
        self.assertEqual(extract_single_cjk_fallback_terms("서"), ["서"])

        with ReijiDatabase(":memory:") as db:
            db.append_turn("ep_ko", "user", "서버 배포 실패 및 데이터베이스 점검")
            hits = db.search_turns_fts("서버 배포 실패")
            self.assertGreaterEqual(len(hits), 1)
            self.assertIn("서버 배포 실패", hits[0]["content"])

            long_hits = db.search_turns_fts("데이터베이스")
            self.assertGreaterEqual(len(long_hits), 1)

    def test_cyrillic_russian_tokenize_and_search(self) -> None:
        text = "Привет сервер"
        self.assertEqual(tokenize_for_fts(text), "привет сервер")
        self.assertEqual(build_fts_query(text), '"привет" AND "сервер"')

        with ReijiDatabase(":memory:") as db:
            db.append_turn("ep_ru", "user", "Привет сервер готов к работе")
            hits = db.search_turns_fts("Привет сервер")
            self.assertGreaterEqual(len(hits), 1)
            self.assertIn("Привет сервер", hits[0]["content"])

            lower_hits = db.search_turns_fts("привет")
            self.assertGreaterEqual(len(lower_hits), 1)

    def test_accent_folding_does_not_truncate_latin_words(self) -> None:
        text = "café résumé"
        self.assertEqual(tokenize_for_fts(text), "cafe resume")
        self.assertEqual(build_fts_query(text), '"cafe" AND "resume"')

        with ReijiDatabase(":memory:") as db:
            db.append_turn("ep_fr", "user", "Update café résumé draft")
            for query in ("café résumé", "cafe", "café", "resume", "résumé"):
                hits = db.search_turns_fts(query)
                self.assertGreaterEqual(len(hits), 1, f"expected hit for {query!r}")

    def test_existing_ascii_and_cjk_tokenization_unchanged(self) -> None:
        self.assertEqual(tokenize_for_fts("配额问题"), "配额 额问 问题")
        self.assertEqual(
            tokenize_for_fts("配额问题", include_unigrams=True),
            "配额 额问 问题 配 额 问 题",
        )
        self.assertEqual(build_fts_query("配额问题"), '"配额 额问 问题"')
        self.assertEqual(
            tokenize_for_fts("配置 API_v2 端口 8080"),
            "配置 api_v2 端口 8080",
        )
        # Japanese voiced/semi-voiced kana marks must be preserved.
        self.assertEqual(tokenize_for_fts("がパ"), "がパ")
        self.assertEqual(build_fts_query("がパ"), '"がパ"')

        # FTS5 operator injection remains safely quoted.
        q = build_fts_query('foo" OR bar:* NOT baz')
        self.assertEqual(q, '"foo" AND "or" AND "bar" AND "not" AND "baz"')


class TestSchemaV3FtsMigration(unittest.TestCase):
    def test_v2_database_migrates_to_v3_and_rebuilds_fts_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_v2.db"

            # Create a database with full Reiji schema, then downgrade it to v2
            # with simulated legacy pre-v3 broken FTS entries.
            with ReijiDatabase(db_path) as db:
                with db.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO raw_turns (episode_id, role, content, created_at)
                        VALUES
                            ('ep1', 'user', '서버 배포 실패', '2026-01-01T00:00:00+00:00'),
                            ('ep1', 'user', 'Привет сервер', '2026-01-01T00:01:00+00:00'),
                            ('ep1', 'user', 'café résumé', '2026-01-01T00:02:00+00:00'),
                            ('ep1', 'user', '配额问题记录', '2026-01-01T00:03:00+00:00')
                        """
                    )
                    conn.execute("DELETE FROM raw_turns_fts;")
                    # Simulate legacy tokenizer output (dropped Hangul/Cyrillic, split accents).
                    conn.executemany(
                        "INSERT INTO raw_turns_fts (rowid, tokenized_content) VALUES (?, ?);",
                        [
                            (1, ""),
                            (2, ""),
                            (3, "caf r sum"),
                            (4, "配额 额问 问题 题记 记录 配 额 问 题 记 录"),
                        ],
                    )
                    conn.execute("DELETE FROM schema_migrations WHERE version >= 3;")
                    conn.execute("PRAGMA user_version = 2;")

            # Re-open with ReijiDatabase to trigger automatic v2 -> v3 migration.
            with ReijiDatabase(db_path) as db:
                with db.read_connection() as conn:
                    self.assertEqual(get_schema_version(conn), 3)
                    self.assertEqual(CURRENT_SCHEMA_VERSION, 3)

                ko_hits = db.search_turns_fts("서버 배포 실패")
                self.assertEqual(len(ko_hits), 1)
                self.assertEqual(ko_hits[0]["content"], "서버 배포 실패")

                ru_hits = db.search_turns_fts("Привет сервер")
                self.assertEqual(len(ru_hits), 1)
                self.assertEqual(ru_hits[0]["content"], "Привет сервер")

                accent_hits = db.search_turns_fts("café résumé")
                self.assertEqual(len(accent_hits), 1)
                self.assertEqual(accent_hits[0]["content"], "café résumé")

                plain_hits = db.search_turns_fts("cafe")
                self.assertEqual(len(plain_hits), 1)

                cjk_hits = db.search_turns_fts("配额问题")
                self.assertEqual(len(cjk_hits), 1)

            self.assertTrue(Path(f"{db_path}.bak-v2").exists())

    def test_v3_migration_is_noop_when_fts_table_absent(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY);")
            conn.execute("PRAGMA user_version = 2;")
            result = apply_schema_migrations(conn)
            self.assertEqual(result["current_version"], 3)
            self.assertEqual(result["applied_versions"], [3])
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
