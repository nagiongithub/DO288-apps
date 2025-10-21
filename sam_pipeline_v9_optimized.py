# Enhanced Software Asset Management (SAM) Enrichment Pipeline V9.0 - Optimized
# NOTE: This script is designed for a Databricks environment (DBR 13.3 LTS or higher).

import os
import sys
import json
import time
import logging
import requests
import re
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Dict, List, Tuple, Optional

from pyspark.sql import SparkSession
from pyspark.sql import functions as F
from pyspark.sql import types as T
from delta.tables import DeltaTable

# --------------------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("sam_pipeline_v9_optimized")

print("=" * 80)
print("SAM ENRICHMENT PIPELINE V9.0 (Optimized) - STARTING")
print("=" * 80)

# --------------------------------------------------------------------------------------
# Databricks helpers
# --------------------------------------------------------------------------------------
try:
    dbutils  # type: ignore
except NameError:
    dbutils = None  # running outside of notebook


def display_df(df, limit: int = 1000):
    """Display helper that works in notebooks and jobs."""
    try:
        if callable(globals().get("display")):
            return display(df.limit(limit))  # type: ignore
    except Exception:
        pass
    df.show(n=limit, truncate=False)

# --------------------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------------------
class Config:
    DATABASE_NAME = "software_asset_management"

    # Secrets
    @staticmethod
    def get_libraries_io_key() -> Optional[str]:
        try:
            if dbutils:
                return dbutils.secrets.get(scope="sam_pipeline", key="libraries_io_api_key")  # type: ignore
        except Exception:
            logger.warning("Libraries.io API key not found in secrets. OSS enrichment will be limited.")
        return None

    # NVD 2.0 API
    NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Rate limits (empirical safe defaults)
    RATE_LIMIT_NVD_RPS = 0.6
    RATE_LIMIT_LIB_RPS = 2.0
    RATE_LIMIT_EOL_RPS = 5.0
    RATE_LIMIT_OSV_RPS = 10.0

    # Timeouts and batch sizes
    API_TIMEOUT = 30
    NVD_RESULTS_PER_PAGE = 2000  # NVD max

    # Processing modes
    INCREMENTAL_MODE = True
    LOOKBACK_DAYS = 7

    # Monitoring thresholds
    ALERT_THRESHOLD_CRITICAL_CVES = 5
    ALERT_THRESHOLD_EOL_DAYS = 90


# --------------------------------------------------------------------------------------
# Utilities
# --------------------------------------------------------------------------------------
class RateLimiter:
    """Token bucket rate limiter."""
    def __init__(self, rps: float):
        self.rate = max(rps, 0.1)
        self.tokens = self.rate
        self.last_update = time.time()

    def acquire(self):
        now = time.time()
        elapsed = now - self.last_update
        self.tokens = min(self.rate, self.tokens + elapsed * self.rate)
        self.last_update = now
        if self.tokens >= 1:
            self.tokens -= 1
            return
        wait_time = (1 - self.tokens) / self.rate
        logger.debug(f"Rate limit: sleeping {wait_time:.2f}s")
        time.sleep(wait_time)
        self.tokens = 0
        self.last_update = time.time()


class PipelineMonitor:
    def __init__(self):
        self.metrics = defaultdict(lambda: {'success': 0, 'failed': 0, 'duration': 0.0})
        self.alerts: List[Dict[str, object]] = []

    def record_success(self, step_name: str, duration: float = 0.0):
        self.metrics[step_name]['success'] += 1
        self.metrics[step_name]['duration'] += duration

    def record_failure(self, step_name: str, error: Optional[str] = None):
        self.metrics[step_name]['failed'] += 1
        if error:
            logger.error(f"Step {step_name} failed: {error}")

    def add_alert(self, severity: str, message: str, details: Optional[dict] = None):
        self.alerts.append({
            'timestamp': datetime.now(),
            'severity': severity,
            'message': message,
            'details': details or {}
        })
        logger.warning(f"ALERT [{severity}]: {message}")

    def get_error_rate(self, step_name: str) -> float:
        metrics = self.metrics[step_name]
        total = metrics['success'] + metrics['failed']
        return (metrics['failed'] / total) if total > 0 else 0.0

    def check_thresholds(self):
        for step_name, metrics in self.metrics.items():
            error_rate = self.get_error_rate(step_name)
            if error_rate > 0.3:
                self.add_alert('HIGH', f'High error rate in {step_name}', {'error_rate': error_rate})

    def generate_report(self) -> str:
        report = []
        report.append("\n" + "=" * 80)
        report.append("PIPELINE MONITORING REPORT")
        report.append("=" * 80)
        for step_name, metrics in sorted(self.metrics.items()):
            total = metrics['success'] + metrics['failed']
            error_rate = self.get_error_rate(step_name)
            avg_duration = metrics['duration'] / metrics['success'] if metrics['success'] > 0 else 0
            report.append(f"\n{step_name}:")
            report.append(f"  Total: {total}, Success: {metrics['success']}, Failed: {metrics['failed']}")
            report.append(f"  Error Rate: {error_rate:.2%}, Avg Duration: {avg_duration:.2f}s")
        if self.alerts:
            report.append("\n" + "=" * 80)
            report.append("ALERTS")
            report.append("=" * 80)
            for alert in self.alerts[:20]:
                report.append(f"{alert['timestamp']} [{alert['severity']}]: {alert['message']}")
        return "\n".join(report)


class DataValidator:
    VERSION_RE = re.compile(r'^[\d\.]+[\w\-]*$')

    @staticmethod
    def validate_version(version: Optional[str]) -> bool:
        if not version:
            return False
        return bool(DataValidator.VERSION_RE.match(str(version)))

    @staticmethod
    def validate_cpe_uri(cpe_uri: Optional[str]) -> bool:
        if not cpe_uri:
            return False
        return cpe_uri.startswith("cpe:2.")

    @staticmethod
    def validate_cve_id(cve_id: Optional[str]) -> bool:
        if not cve_id:
            return False
        return bool(re.match(r'^CVE-\d{4}-\d{4,}$', cve_id))

    @staticmethod
    def sanitize_product_name(name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        sanitized = re.sub(r'[^a-z0-9_\-]', '', name.lower())
        return sanitized[:100] if sanitized else None


monitor = PipelineMonitor()

# --------------------------------------------------------------------------------------
# Spark Session
# --------------------------------------------------------------------------------------
spark = (
    SparkSession.builder
        .appName("SAMPipelineV9_Optimized")
        .config("spark.sql.adaptive.enabled", "true")
        .config("spark.sql.adaptive.coalescePartitions.enabled", "true")
        .config("spark.sql.adaptive.skewJoin.enabled", "true")
        .config("spark.databricks.delta.optimizeWrite.enabled", "true")
        .config("spark.databricks.delta.autoCompact.enabled", "true")
        # Do NOT pin shuffle partitions; let AQE decide
        # .config("spark.sql.shuffle.partitions", "200")
        .getOrCreate()
)

spark.sql(f"CREATE DATABASE IF NOT EXISTS {Config.DATABASE_NAME}")
spark.sql(f"USE {Config.DATABASE_NAME}")

run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
run_start_time = datetime.now()

# --------------------------------------------------------------------------------------
# Schema setup
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 2: Initializing Database Schema")
logger.info("=" * 80)

schema_step_start = time.time()
try:
    # Detect existing tables (lightweight)
    tables_exist = False
    try:
        spark.sql("SELECT 1 FROM software_inventory LIMIT 1").collect()
        tables_exist = True
        logger.info("Existing tables found - incremental mode enabled")
    except Exception:
        logger.info("No existing tables - running full initialization")

    if not tables_exist or not Config.INCREMENTAL_MODE:
        spark.sql("DROP TABLE IF EXISTS software_inventory")
        spark.sql(
            """
            CREATE TABLE software_inventory (
                inventory_id STRING,
                discovered_name STRING,
                version STRING,
                hostname STRING,
                enriched BOOLEAN,
                created_at TIMESTAMP,
                updated_at TIMESTAMP,
                vendor STRING,
                product STRING,
                cpe_uri STRING,
                cve_count INT,
                critical_cve_count INT,
                high_cve_count INT,
                medium_cve_count INT,
                is_eol BOOLEAN,
                eol_date DATE,
                support_status STRING,
                oss_cve_count INT,
                oss_critical_cve_count INT,
                oss_status BOOLEAN,
                package_manager STRING,
                license STRING,
                repository_url STRING,
                latest_version STRING,
                enrichment_status STRING,
                error_message STRING,
                last_enrichment_run_id STRING,
                enrichment_error_count INT
            ) USING DELTA
            """
        )

        spark.sql("DROP TABLE IF EXISTS nvd_cve_data")
        spark.sql(
            """
            CREATE TABLE nvd_cve_data (
                cve_id STRING,
                severity STRING,
                base_score DOUBLE,
                published_date TIMESTAMP,
                last_modified TIMESTAMP,
                cpe_uris ARRAY<STRING>,
                ingestion_timestamp TIMESTAMP
            ) USING DELTA
            """
        )

        spark.sql("DROP TABLE IF EXISTS cpe_cache")
        spark.sql(
            """
            CREATE TABLE cpe_cache (
                cpe_uri STRING,
                vendor STRING,
                product STRING,
                version STRING,
                created_at TIMESTAMP,
                last_validated TIMESTAMP
            ) USING DELTA
            """
        )

        spark.sql("DROP TABLE IF EXISTS enrichment_audit")
        spark.sql(
            """
            CREATE TABLE enrichment_audit (
                run_id STRING,
                run_timestamp TIMESTAMP,
                step_name STRING,
                status STRING,
                records_processed INT,
                records_enriched INT,
                records_failed INT,
                duration_seconds DOUBLE,
                error_details STRING,
                metadata STRING
            ) USING DELTA
            """
        )

    # Enable auto-optimize on key tables
    for tbl in ["software_inventory", "nvd_cve_data", "cpe_cache"]:
        spark.sql(f"ALTER TABLE {tbl} SET TBLPROPERTIES (delta.autoOptimize.optimizeWrite = true, delta.autoOptimize.autoCompact = true)")

    # Audit start
    spark.sql(
        f"""
        INSERT INTO enrichment_audit
        VALUES (
            '{run_id}', current_timestamp(), 'pipeline_start', 'running', 0, 0, 0, 0.0, NULL,
            '{{"incremental": {str(Config.INCREMENTAL_MODE).lower()}, "lookback_days": {Config.LOOKBACK_DAYS}}}'
        )
        """
    )

    monitor.record_success("schema_setup", time.time() - schema_step_start)
    logger.info("✅ Schema setup completed successfully")
except Exception as e:
    monitor.record_failure("schema_setup", str(e))
    logger.exception("Error during schema setup")
    sys.exit(1)

# --------------------------------------------------------------------------------------
# Step 3: NVD ingest (incremental, paginated, Spark JSON reader)
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 3: Loading NVD CVE Feed (Incremental)")
logger.info("=" * 80)

nvd_rate = RateLimiter(Config.RATE_LIMIT_NVD_RPS)


def iso8601(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000") + "Z"


def fetch_nvd_pages_to_dbfs(start_iso: str, end_iso: str, out_dir: str) -> int:
    os.makedirs(f"/dbfs/{out_dir}", exist_ok=True)
    params = {
        "lastModStartDate": start_iso,
        "lastModEndDate": end_iso,
        "startIndex": 0,
        "resultsPerPage": Config.NVD_RESULTS_PER_PAGE,
    }
    total = None
    part = 0
    written = 0
    while True:
        nvd_rate.acquire()
        resp = requests.get(Config.NVD_API_BASE_URL, params=params, timeout=300)
        resp.raise_for_status()
        payload = resp.json()
        total = payload.get("totalResults", total if total is not None else 0)
        vulns = payload.get("vulnerabilities", [])
        if not vulns:
            break
        # Write JSON Lines with inner cve object per line
        with open(f"/dbfs/{out_dir}/page-{part:05d}.json", "w") as f:
            for v in vulns:
                cve = v.get("cve", {})
                f.write(json.dumps(cve) + "\n")
                written += 1
        part += 1
        params["startIndex"] += params["resultsPerPage"]
        if params["startIndex"] >= (total or 0):
            break
    return written


def load_nvd_into_delta(spark: SparkSession, out_dir: str) -> int:
    raw = spark.read.json(f"dbfs:/{out_dir}/*.json")

    # Select typed fields and extract CPE URIs
    severity_expr = "coalesce(metrics.cvssMetricV31[0].cvssData.baseSeverity, metrics.cvssMetricV30[0].cvssData.baseSeverity)"
    score_expr = "coalesce(double(metrics.cvssMetricV31[0].cvssData.baseScore), double(metrics.cvssMetricV30[0].cvssData.baseScore))"
    # Extract CPE URIs (criteria in NVD 2.0); include cpe23Uri defensive fallback
    cpe_expr = (
        "filter(transform(flatten(transform(configurations.nodes, n -> n.cpeMatch)), "
        "m -> coalesce(m.criteria, m.cpe23Uri)), x -> x is not null)"
    )

    nvd_df = (
        raw.select(
            F.col("id").alias("cve_id"),
            F.expr(severity_expr).alias("severity"),
            F.expr(score_expr).alias("base_score"),
            F.to_timestamp("published").alias("published_date"),
            F.to_timestamp("lastModified").alias("last_modified"),
            F.expr(cpe_expr).alias("cpe_uris"),
        )
        .withColumn("cpe_uris", F.array_distinct(F.col("cpe_uris")))
        .withColumn("ingestion_timestamp", F.current_timestamp())
    )

    # Upsert (MERGE) by cve_id with last_modified comparison
    nvd_df.createOrReplaceTempView("nvd_temp")
    spark.sql(
        """
        MERGE INTO nvd_cve_data AS t
        USING nvd_temp AS s
        ON t.cve_id = s.cve_id
        WHEN MATCHED AND s.last_modified > t.last_modified THEN UPDATE SET *
        WHEN NOT MATCHED THEN INSERT *
        """
    )

    inserted = spark.sql("SELECT COUNT(*) AS c FROM nvd_temp").collect()[0]["c"]
    return int(inserted)


nvd_step_start = time.time()
try:
    start_iso = None
    end_iso = iso8601(datetime.utcnow())
    # Determine incremental window
    try:
        last = spark.sql("SELECT max(last_modified) AS last_mod FROM nvd_cve_data").collect()[0]["last_mod"]
    except Exception:
        last = None
    if Config.INCREMENTAL_MODE and last is not None:
        # overlap by 1 day to be safe
        start_iso = iso8601((last - timedelta(days=1)).to_pydatetime())
        logger.info(f"NVD incremental window: {start_iso} -> {end_iso}")
    else:
        start_iso = iso8601((datetime.utcnow() - timedelta(days=Config.LOOKBACK_DAYS)))
        logger.info(f"NVD initial window: {start_iso} -> {end_iso}")

    out_dir = f"tmp/sam/nvd/{run_id}"
    written = fetch_nvd_pages_to_dbfs(start_iso, end_iso, out_dir)
    logger.info(f"Downloaded {written} CVEs (lines) to dbfs:/{out_dir}")

    if written > 0:
        inserted = load_nvd_into_delta(spark, out_dir)
        logger.info(f"✅ Ingested/Upserted {inserted} CVE rows into nvd_cve_data")
    else:
        logger.info("No new CVEs to ingest in the selected window")

    # Build/refresh CPE cache from nvd_cve_data
    spark.sql(
        """
        CREATE OR REPLACE TEMP VIEW nvd_cpe AS
        SELECT cve_id, cpe_uri
        FROM nvd_cve_data
        LATERAL VIEW EXPLODE(cpe_uris) e AS cpe_uri
        WHERE cpe_uri IS NOT NULL
        """
    )

    spark.sql(
        """
        CREATE OR REPLACE TEMP VIEW cpe_cache_temp AS
        SELECT
          cpe_uri,
          lower(split(cpe_uri, ':')[4]) AS vendor,
          lower(split(cpe_uri, ':')[5]) AS product,
          split(cpe_uri, ':')[6]        AS version,
          current_timestamp()           AS created_at,
          current_timestamp()           AS last_validated
        FROM nvd_cpe
        GROUP BY cpe_uri, lower(split(cpe_uri, ':')[4]), lower(split(cpe_uri, ':')[5]), split(cpe_uri, ':')[6]
        """
    )

    spark.sql(
        """
        MERGE INTO cpe_cache t
        USING cpe_cache_temp s
        ON t.cpe_uri = s.cpe_uri
        WHEN MATCHED THEN UPDATE SET t.last_validated = s.last_validated
        WHEN NOT MATCHED THEN INSERT *
        """
    )

    cpe_count = spark.sql("SELECT COUNT(*) AS c FROM cpe_cache").collect()[0]["c"]
    logger.info(f"✅ CPE cache size: {cpe_count}")

    step_duration = time.time() - nvd_step_start
    monitor.record_success("nvd_ingestion", step_duration)
    spark.sql(
        f"""
        INSERT INTO enrichment_audit
        VALUES ('{run_id}', current_timestamp(), 'nvd_ingestion', 'completed', {written}, {cpe_count}, 0, {step_duration}, NULL,
                '{{"downloaded": {written}, "cpe_cache": {cpe_count}}}')
        """
    )
except Exception as e:
    step_duration = time.time() - nvd_step_start
    logger.exception("Error loading NVD feed")
    monitor.record_failure("nvd_ingestion", str(e))
    spark.sql(
        f"""
        INSERT INTO enrichment_audit
        VALUES ('{run_id}', current_timestamp(), 'nvd_ingestion', 'failed', 0, 0, 1, {step_duration}, '{str(e)[:500]}', NULL)
        """
    )

# --------------------------------------------------------------------------------------
# Step 4: Load sample inventory (only for bootstrap/no tables)
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 4: Loading Sample Inventory Data (if empty)")
logger.info("=" * 80)

try:
    inv_count = spark.sql("SELECT COUNT(*) AS c FROM software_inventory").collect()[0]["c"]
    if inv_count == 0:
        spark.sql(
            """
            INSERT INTO software_inventory 
            (inventory_id, discovered_name, version, hostname, enriched, created_at, updated_at, enrichment_status, enrichment_error_count)
            VALUES
            ('inv_001', 'Oracle Database 19c Enterprise', '19.0.0.0', 'db-server-01', false, current_timestamp(), current_timestamp(), 'pending', 0),
            ('inv_002', 'Microsoft SQL Server 2019', '2019', 'sql-server-01', false, current_timestamp(), current_timestamp(), 'pending', 0),
            ('inv_003', 'Oracle Database 11g', '11.2.0.4', 'legacy-db-01', false, current_timestamp(), current_timestamp(), 'pending', 0),
            ('inv_004', 'Python Package: requests', '2.31.0', 'cluster-worker', false, current_timestamp(), current_timestamp(), 'pending', 0),
            ('inv_005', 'Windows Server 2012 R2', '2012', 'win-server-01', false, current_timestamp(), current_timestamp(), 'pending', 0)
            """
        )
        logger.info("✅ Loaded sample inventory records")
except Exception:
    logger.warning("Could not check or load sample inventory (non-fatal)")

# --------------------------------------------------------------------------------------
# Step 5: Ingest Databricks compute packages
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 5: Ingesting Databricks Compute Software")
logger.info("=" * 80)

from pkg_resources import working_set


def get_installed_packages() -> List[dict]:
    packages = []
    excluded = ("pyspark", "delta-spark", "ipykernel", "setuptools", "pip", "wheel", "dbutils")
    for pkg in working_set:
        try:
            if not pkg.key.startswith(excluded) and DataValidator.validate_version(pkg.version):
                packages.append({
                    "discovered_name": f"Python Package: {pkg.key}",
                    "version": pkg.version,
                    "vendor_name": "python",
                    "product_name": DataValidator.sanitize_product_name(pkg.key)
                })
        except Exception:
            continue
    return packages

compute_step_start = time.time()
try:
    try:
        if dbutils:
            cluster_id = dbutils.notebook.entry_point.getDbutils().notebook().getContext().clusterId().get()  # type: ignore
        else:
            cluster_id = spark.conf.get("spark.databricks.clusterUsageTags.clusterId", "unknown_cluster")
    except Exception:
        cluster_id = spark.conf.get("spark.databricks.clusterUsageTags.clusterId", "unknown_cluster")

    compute_hostname = f"DATABRICKS_COMPUTE_{cluster_id}"
    installed_packages = get_installed_packages()

    if installed_packages:
        schema = T.StructType([
            T.StructField("discovered_name", T.StringType()),
            T.StructField("version", T.StringType()),
            T.StructField("vendor_name", T.StringType()),
            T.StructField("product_name", T.StringType()),
        ])
        installed_df = spark.createDataFrame(installed_packages, schema)
        ingest_df = (
            installed_df
            .withColumn("inventory_id", F.concat(F.lit("COMP_"), F.sha1(F.concat_ws("|", F.col("product_name"), F.col("version"), F.lit(compute_hostname)))))
            .withColumn("hostname", F.lit(compute_hostname))
            .withColumn("vendor", F.col("vendor_name"))
            .withColumn("product", F.col("product_name"))
            .withColumn("enriched", F.lit(False))
            .withColumn("created_at", F.current_timestamp())
            .withColumn("updated_at", F.current_timestamp())
            .withColumn("enrichment_status", F.lit("pending"))
            .withColumn("enrichment_error_count", F.lit(0))
            .withColumn("cpe_uri", F.lit(None).cast("string"))
            .withColumn("cve_count", F.lit(None).cast("int"))
            .withColumn("critical_cve_count", F.lit(None).cast("int"))
            .withColumn("high_cve_count", F.lit(None).cast("int"))
            .withColumn("medium_cve_count", F.lit(None).cast("int"))
            .withColumn("is_eol", F.lit(None).cast("boolean"))
            .withColumn("eol_date", F.lit(None).cast("date"))
            .withColumn("support_status", F.lit(None).cast("string"))
            .withColumn("oss_cve_count", F.lit(None).cast("int"))
            .withColumn("oss_critical_cve_count", F.lit(None).cast("int"))
            .withColumn("oss_status", F.lit(None).cast("boolean"))
            .withColumn("package_manager", F.lit(None).cast("string"))
            .withColumn("license", F.lit(None).cast("string"))
            .withColumn("repository_url", F.lit(None).cast("string"))
            .withColumn("latest_version", F.lit(None).cast("string"))
            .withColumn("error_message", F.lit(None).cast("string"))
            .withColumn("last_enrichment_run_id", F.lit(None).cast("string"))
        )

        DeltaTable.forName(spark, "software_inventory").alias("t") \
            .merge(ingest_df.alias("s"), "t.inventory_id = s.inventory_id") \
            .whenMatchedUpdate(set={
                "version": "s.version",
                "updated_at": "current_timestamp()",
                "enrichment_status": "s.enrichment_status"
            }) \
            .whenNotMatchedInsertAll() \
            .execute()

        ingested_count = ingest_df.count()
        logger.info(f"✅ Ingested {ingested_count} packages from compute environment")

        step_duration = time.time() - compute_step_start
        monitor.record_success("compute_ingestion", step_duration)
        spark.sql(
            f"""
            INSERT INTO enrichment_audit 
            VALUES ('{run_id}', current_timestamp(), 'compute_ingestion', 'completed', {ingested_count}, {ingested_count}, 0, {step_duration}, NULL, '{{"packages": {ingested_count}}}')
            """
        )
    else:
        monitor.record_failure("compute_ingestion", "No packages found")
        logger.warning("No packages found in compute environment")
except Exception as e:
    step_duration = time.time() - compute_step_start
    monitor.record_failure("compute_ingestion", str(e))
    logger.exception("Error ingesting compute packages")
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'compute_ingestion', 'failed', 0, 0, 1, {step_duration}, '{str(e)[:500]}', NULL)
        """
    )

# --------------------------------------------------------------------------------------
# Step 6: Normalization & CPE matching (optimized joins)
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 6: Software Normalization and CPE Matching")
logger.info("=" * 80)

norm_step_start = time.time()
try:
    lookback_clause = ""
    if Config.INCREMENTAL_MODE:
        lookback_date = (datetime.now() - timedelta(days=Config.LOOKBACK_DAYS)).strftime('%Y-%m-%d')
        lookback_clause = f"AND (enrichment_status = 'pending' OR updated_at >= '{lookback_date}')"

    spark.sql(
        f"""
        UPDATE software_inventory
        SET 
            vendor = lower(CASE
                WHEN lower(discovered_name) LIKE '%oracle%' THEN 'oracle'
                WHEN lower(discovered_name) LIKE '%microsoft sql%' THEN 'microsoft'
                WHEN lower(discovered_name) LIKE '%windows%' THEN 'microsoft'
                WHEN lower(discovered_name) LIKE '%python package:%' THEN 'python'
                WHEN lower(discovered_name) LIKE '%apache%' THEN 'apache'
                WHEN lower(discovered_name) LIKE '%nginx%' THEN 'f5'
                WHEN lower(discovered_name) LIKE '%mysql%' THEN 'oracle'
                WHEN lower(discovered_name) LIKE '%postgresql%' THEN 'postgresql'
                ELSE vendor
            END),
            product = lower(CASE
                WHEN lower(discovered_name) LIKE '%oracle database%' THEN 'database'
                WHEN lower(discovered_name) LIKE '%sql server%' THEN 'sql_server'
                WHEN lower(discovered_name) LIKE '%windows server 2012%' THEN 'windows_server_2012'
                WHEN lower(discovered_name) LIKE '%windows server%' THEN 'windows_server'
                WHEN discovered_name LIKE 'Python Package: %' THEN TRIM(REGEXP_REPLACE(SUBSTR(discovered_name, 17), '[^a-zA-Z0-9_-]', ''))
                ELSE product
            END),
            updated_at = current_timestamp()
        WHERE enriched = false {lookback_clause}
        """
    )

    normalized_count = spark.sql(
        f"""
        SELECT COUNT(*) AS c FROM software_inventory 
        WHERE vendor IS NOT NULL AND product IS NOT NULL AND enriched = false {lookback_clause}
        """
    ).collect()[0]["c"]

    # Build normalized keys
    spark.sql(
        f"""
        CREATE OR REPLACE TEMP VIEW inv_keys AS
        SELECT
          inventory_id,
          lower(vendor) AS vendor,
          regexp_replace(lower(product), '[-_]', '') AS product_norm,
          split(coalesce(version, ''), '\\.')[0] AS major
        FROM software_inventory
        WHERE enriched = false AND vendor IS NOT NULL AND product IS NOT NULL {lookback_clause}
        """
    )

    spark.sql(
        """
        CREATE OR REPLACE TEMP VIEW cpe_keys AS
        SELECT
          cpe_uri,
          lower(vendor) AS vendor,
          regexp_replace(lower(product), '[-_]', '') AS product_norm,
          split(coalesce(nullif(version,''), '*'), '\\.')[0] AS major_or_star
        FROM cpe_cache
        """
    )

    # Exact major match and '*' fallback in a single pass using preference (major first)
    spark.sql(
        """
        CREATE OR REPLACE TEMP VIEW inv_cpe_match AS
        SELECT /*+ BROADCAST(c) */
          i.inventory_id,
          FIRST(c.cpe_uri, true) AS cpe_uri
        FROM inv_keys i
        JOIN cpe_keys c
          ON i.vendor = c.vendor AND i.product_norm = c.product_norm AND (i.major = c.major_or_star OR c.major_or_star = '*')
        GROUP BY i.inventory_id
        """
    )

    spark.sql(
        """
        MERGE INTO software_inventory t
        USING inv_cpe_match s
        ON t.inventory_id = s.inventory_id
        WHEN MATCHED THEN UPDATE SET t.cpe_uri = s.cpe_uri, t.updated_at = current_timestamp()
        """
    )

    final_matched = spark.sql(
        f"""
        SELECT COUNT(*) AS c FROM software_inventory 
        WHERE cpe_uri IS NOT NULL AND enriched = false {lookback_clause}
        """
    ).collect()[0]["c"]

    logger.info(f"✅ Normalized {normalized_count} records; matched {final_matched} to CPE URIs")

    step_duration = time.time() - norm_step_start
    monitor.record_success("normalization", step_duration)
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'normalization', 'completed', {normalized_count}, {final_matched}, 0, {step_duration}, NULL,
                '{{"normalized": {normalized_count}, "matched": {final_matched}}}')
        """
    )
except Exception as e:
    step_duration = time.time() - norm_step_start
    monitor.record_failure("normalization", str(e))
    logger.exception("Error during normalization")
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'normalization', 'failed', 0, 0, 1, {step_duration}, '{str(e)[:500]}', NULL)
        """
    )

# --------------------------------------------------------------------------------------
# Step 7: NVD vulnerability enrichment (using cpe_uris array)
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 7: NVD Vulnerability Enrichment")
logger.info("=" * 80)

nvd_enrich_start = time.time()
try:
    # Flatten CVE-CPE mapping
    flat_df = spark.sql(
        """
        SELECT 
          cve_id,
          explode_outer(cpe_uris) AS cpe_uri,
          severity,
          base_score
        FROM nvd_cve_data
        """
    )

    nvd_summary_df = (
        flat_df.groupBy("cpe_uri").agg(
            F.countDistinct("cve_id").alias("cve_count"),
            F.sum(F.when(F.upper(F.col("severity")) == F.lit("CRITICAL"), 1).otherwise(0)).alias("critical_cve_count"),
            F.sum(F.when(F.upper(F.col("severity")) == F.lit("HIGH"), 1).otherwise(0)).alias("high_cve_count"),
            F.sum(F.when(F.upper(F.col("severity")) == F.lit("MEDIUM"), 1).otherwise(0)).alias("medium_cve_count"),
        )
    )

    to_update_df = spark.sql(
        """
        SELECT inventory_id, cpe_uri 
        FROM software_inventory 
        WHERE enriched = false AND cpe_uri IS NOT NULL
        """
    ).join(nvd_summary_df, "cpe_uri", "left")

    to_update_df.createOrReplaceTempView("nvd_enrichment_temp")

    spark.sql(
        """
        MERGE INTO software_inventory AS t
        USING nvd_enrichment_temp AS s
        ON t.inventory_id = s.inventory_id
        WHEN MATCHED THEN
          UPDATE SET
            t.cve_count = COALESCE(s.cve_count, 0),
            t.critical_cve_count = COALESCE(s.critical_cve_count, 0),
            t.high_cve_count = COALESCE(s.high_cve_count, 0),
            t.medium_cve_count = COALESCE(s.medium_cve_count, 0),
            t.updated_at = current_timestamp()
        """
    )

    enriched_count = spark.sql("SELECT COUNT(*) AS c FROM software_inventory WHERE cve_count IS NOT NULL").collect()[0]["c"]

    # Alerts for critical
    critical_software = spark.sql(
        f"""
        SELECT discovered_name, hostname, critical_cve_count, cve_count
        FROM software_inventory
        WHERE critical_cve_count >= {Config.ALERT_THRESHOLD_CRITICAL_CVES}
        LIMIT 100
        """
    ).collect()

    for sw in critical_software:
        monitor.add_alert(
            'CRITICAL',
            f"High-risk software detected: {sw['discovered_name']} on {sw['hostname']}",
            {'critical_cves': sw['critical_cve_count'], 'total_cves': sw['cve_count']}
        )

    step_duration = time.time() - nvd_enrich_start
    monitor.record_success("nvd_enrichment", step_duration)
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'nvd_enrichment', 'completed', {enriched_count}, {enriched_count}, 0, {step_duration}, NULL,
                '{{"enriched": {enriched_count}, "critical_alerts": {len(critical_software)}}}')
        """
    )
    logger.info(f"✅ Enriched {enriched_count} records with NVD vulnerability data")
except Exception as e:
    step_duration = time.time() - nvd_enrich_start
    monitor.record_failure("nvd_enrichment", str(e))
    logger.exception("Error during NVD enrichment")
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'nvd_enrichment', 'failed', 0, 0, 1, {step_duration}, '{str(e)[:500]}', NULL)
        """
    )

# --------------------------------------------------------------------------------------
# Step 8: EOL enrichment (batched, no per-row UDFs)
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 8: End-of-Life (EOL) Enrichment")
logger.info("=" * 80)

eol_rate = RateLimiter(Config.RATE_LIMIT_EOL_RPS)

EOL_PRODUCT_MAP = {
    'database': 'oracle-database',
    'sql_server': 'mssqlserver',
    'windows_server': 'windows-server',
    'windows': 'windows',
    'ubuntu': 'ubuntu',
    'centos': 'centos',
    'redis': 'redis',
    'postgresql': 'postgresql',
    'mysql': 'mysql'
}

def fetch_eol_map(keys: List[Tuple[str, str]]) -> Dict[Tuple[str, str], dict]:
    out: Dict[Tuple[str, str], dict] = {}
    today = datetime.now().strftime('%Y-%m-%d')
    by_product: Dict[str, List[str]] = defaultdict(list)
    for product, major in keys:
        by_product[product].append(major)
    for product, majors in by_product.items():
        api_product = EOL_PRODUCT_MAP.get(product, product)
        try:
            eil_url = f"https://endoflife.date/api/{api_product}.json"
            if len(majors) == 0:
                continue
            # Rate limit per product
            eil_rate = RateLimiter(Config.RATE_LIMIT_EOL_RPS)
            eil_rate.acquire()
            resp = requests.get(eil_url, timeout=Config.API_TIMEOUT)
            if resp.status_code != 200:
                continue
            data = resp.json()
            for major in set(majors):
                best = None
                for cycle in data:
                    cycle_ver = str(cycle.get('cycle', ''))
                    if cycle_ver.startswith(major) or cycle_ver == major:
                        best = cycle
                        break
                if best:
                    eol_value = best.get('eol')
                    support_value = best.get('support')
                    is_eol = bool(eol_value and str(eol_value) < today)
                    if support_value and support_value != False:
                        support_status = 'out_of_support' if str(support_value) < today else 'supported'
                    else:
                        support_status = 'eol' if is_eol else 'active'
                    out[(product, major)] = {
                        'eol_date': str(eol_value) if eol_value else None,
                        'is_eol': is_eol,
                        'support_status': support_status
                    }
        except Exception:
            continue
    return out

eol_step_start = time.time()
try:
    base_df = spark.sql(
        """
        SELECT inventory_id, lower(product) AS product, split(coalesce(version,''), '\\.')[0] AS major
        FROM software_inventory
        WHERE enriched = false AND cpe_uri IS NOT NULL
        """
    )
    keys = base_df.select("product", "major").distinct().collect()
    key_list: List[Tuple[str, str]] = [(r["product"], r["major"]) for r in keys if r["product"]]
    eol_map = fetch_eol_map(key_list)
    eol_rows = [{"product": k[0], "major": k[1], **v} for k, v in eol_map.items()]
    if eol_rows:
        eol_df = spark.createDataFrame(eol_rows)
        enriched = base_df.join(eol_df, ["product", "major"], "left")
        enriched.createOrReplaceTempView("eol_enrichment_temp")
        spark.sql(
            """
            MERGE INTO software_inventory t
            USING eol_enrichment_temp s
            ON t.inventory_id = s.inventory_id
            WHEN MATCHED THEN UPDATE SET
              t.eol_date = to_date(s.eol_date),
              t.is_eol = s.is_eol,
              t.support_status = s.support_status,
              t.updated_at = current_timestamp()
            """
        )
    eol_success = spark.sql("SELECT COUNT(*) AS c FROM software_inventory WHERE eol_date IS NOT NULL OR is_eol IS NOT NULL").collect()[0]["c"]

    # EOL soon alerts
    eol_soon = spark.sql(
        f"""
        SELECT discovered_name, hostname, eol_date
        FROM software_inventory
        WHERE eol_date IS NOT NULL AND eol_date BETWEEN current_date() AND date_add(current_date(), {Config.ALERT_THRESHOLD_EOL_DAYS})
        LIMIT 200
        """
    ).collect()
    for sw in eol_soon:
        monitor.add_alert('MEDIUM', f"Software approaching EOL: {sw['discovered_name']} on {sw['hostname']}", {'eol_date': str(sw['eol_date'])})

    step_duration = time.time() - eil_rate.last_update if 'eil_rate' in locals() else (time.time() - eol_step_start)
    monitor.record_success("eol_enrichment", step_duration)
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'eol_enrichment', 'completed', {eol_success}, {eol_success}, 0, {step_duration}, NULL,
                '{{"eol_enriched": {eol_success}, "alerts": {len(eol_soon)}}}')
        """
    )
    logger.info(f"✅ EOL enrichment completed; updated records: {eol_success}")
except Exception as e:
    step_duration = time.time() - eol_step_start
    monitor.record_failure("eol_enrichment", str(e))
    logger.exception("Error during EOL enrichment")
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'eol_enrichment', 'failed', 0, 0, 1, {step_duration}, '{str(e)[:500]}', NULL)
        """
    )

# --------------------------------------------------------------------------------------
# Step 9: OSS (Libraries.io) and OSV enrichment (batched)
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 9: OSS (Libraries.io) and OSV Enrichment")
logger.info("=" * 80)

lib_rate = RateLimiter(Config.RATE_LIMIT_LIB_RPS)
osv_rate = RateLimiter(Config.RATE_LIMIT_OSV_RPS)


def fetch_libraries_io(pkgs: List[Tuple[str, str]]) -> List[dict]:
    api_key = Config.get_libraries_io_key()
    results: List[dict] = []
    if not api_key:
        logger.warning("Libraries.io API key missing; skipping OSS metadata")
        return results
    for vendor, product in pkgs:
        if vendor != "python" or not product:
            continue
        lib_rate.acquire()
        try:
            url = f"https://libraries.io/api/pypi/{product}"
            resp = requests.get(url, params={"api_key": api_key}, timeout=Config.API_TIMEOUT)
            if resp.status_code != 200:
                continue
            d = resp.json()
            results.append({
                "vendor": "python",
                "product": product,
                "oss_status": True,
                "package_manager": "pypi",
                "license": d.get("licenses") or d.get("license"),
                "repository_url": d.get("repository_url"),
                "latest_version": d.get("latest_release_number")
            })
        except Exception:
            continue
    return results


def fetch_osv(entries: List[Tuple[str, str, str]]) -> List[dict]:
    # entries: (ecosystem, product, version)
    results: List[dict] = []
    for eco, product, version in entries:
        if not eco or not product or not version:
            continue
        osv_rate.acquire()
        payload = {"package": {"name": product, "ecosystem": eco}, "version": version}
        try:
            resp = requests.post("https://api.osv.dev/v1/query", json=payload, timeout=Config.API_TIMEOUT)
            if resp.status_code != 200:
                continue
            data = resp.json()
            vulns = data.get('vulns', [])
            total_count = len(vulns)
            critical_count = 0
            for v in vulns:
                sev = json.dumps(v).upper()
                if "CRITICAL" in sev:
                    critical_count += 1
            results.append({
                "ecosystem": eco,
                "product": product,
                "version": version,
                "oss_cve_count": total_count,
                "oss_critical_cve_count": critical_count
            })
        except Exception:
            continue
    return results

oss_step_start = time.time()
try:
    # OSS metadata for Python packages only
    inv_for_oss = spark.sql(
        """
        SELECT DISTINCT lower(vendor) AS vendor, lower(regexp_replace(product, '[^a-z0-9_-]', '')) AS product
        FROM software_inventory
        WHERE enriched = false AND lower(vendor) = 'python' AND product IS NOT NULL
        """
    ).collect()
    pkg_keys = [(r["vendor"], r["product"]) for r in inv_for_oss if r["product"]]
    lib_rows = fetch_libraries_io(pkg_keys)

    if lib_rows:
        lib_df = spark.createDataFrame(lib_rows)
        to_update = spark.sql(
            """
            SELECT inventory_id, lower(vendor) AS vendor, lower(regexp_replace(product, '[^a-z0-9_-]', '')) AS product
            FROM software_inventory
            WHERE enriched = false
            """
        )
        to_update.join(lib_df, ["vendor", "product"], "left").createOrReplaceTempView("oss_enrichment_temp")
        spark.sql(
            """
            MERGE INTO software_inventory t
            USING oss_enrichment_temp s
            ON t.inventory_id = s.inventory_id
            WHEN MATCHED THEN UPDATE SET
              t.oss_status = coalesce(s.oss_status, t.oss_status),
              t.package_manager = coalesce(s.package_manager, t.package_manager),
              t.license = coalesce(s.license, t.license),
              t.repository_url = coalesce(s.repository_url, t.repository_url),
              t.latest_version = coalesce(s.latest_version, t.latest_version),
              t.updated_at = current_timestamp()
            """
        )

    # OSV enrichment for OSS packages that have package_manager populated
    osv_keys_df = spark.sql(
        """
        SELECT DISTINCT 
          CASE WHEN lower(package_manager) = 'pypi' THEN 'PyPI' END AS ecosystem,
          lower(regexp_replace(product, '[^a-z0-9_-]', '')) AS product,
          version
        FROM software_inventory
        WHERE oss_status = true AND package_manager IS NOT NULL AND product IS NOT NULL AND version IS NOT NULL
        """
    ).na.drop(subset=["ecosystem", "product", "version"]).collect()

    osv_keys = [(r["ecosystem"], r["product"], r["version"]) for r in osv_keys_df]
    osv_rows = fetch_osv(osv_keys)

    if osv_rows:
        osv_df = spark.createDataFrame(osv_rows)
        inv_osv_df = spark.sql(
            """
            SELECT inventory_id,
              CASE WHEN lower(package_manager) = 'pypi' THEN 'PyPI' END AS ecosystem,
              lower(regexp_replace(product, '[^a-z0-9_-]', '')) AS product,
              version
            FROM software_inventory
            WHERE oss_status = true AND package_manager IS NOT NULL
            """
        )
        inv_osv_df.join(osv_df, ["ecosystem", "product", "version"], "left") \
            .createOrReplaceTempView("osv_enrichment_temp")
        spark.sql(
            """
            MERGE INTO software_inventory t
            USING osv_enrichment_temp s
            ON t.inventory_id = s.inventory_id
            WHEN MATCHED THEN UPDATE SET
              t.oss_cve_count = coalesce(s.oss_cve_count, 0),
              t.oss_critical_cve_count = coalesce(s.oss_critical_cve_count, 0),
              t.cve_count = coalesce(t.cve_count, 0) + coalesce(s.oss_cve_count, 0),
              t.critical_cve_count = coalesce(t.critical_cve_count, 0) + coalesce(s.oss_critical_cve_count, 0),
              t.updated_at = current_timestamp()
            """
        )

    enriched_count = spark.sql("SELECT COUNT(*) AS c FROM software_inventory WHERE oss_status = true").collect()[0]["c"]
    step_duration = time.time() - oss_step_start
    monitor.record_success("oss_enrichment", step_duration)
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'oss_enrichment', 'completed', {enriched_count}, {enriched_count}, 0, {step_duration}, NULL,
                '{{"oss_enriched": {enriched_count}}}')
        """
    )
    logger.info(f"✅ OSS enrichment completed: {enriched_count} OSS packages")
except Exception as e:
    step_duration = time.time() - oss_step_start
    monitor.record_failure("oss_enrichment", str(e))
    logger.exception("Error during OSS enrichment")
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'oss_enrichment', 'failed', 0, 0, 1, {step_duration}, '{str(e)[:500]}', NULL)
        """
    )

# --------------------------------------------------------------------------------------
# Step 10: License normalization
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 10: License Normalization")
logger.info("=" * 80)

license_step_start = time.time()
try:
    inv = spark.sql("SELECT inventory_id, license FROM software_inventory")
    norm = (
        inv.withColumn(
            "normalized_license",
            F.when(F.col("license").isin("MIT", "Apache-2.0", "GPL-3.0", "BSD-3-Clause", "ISC", "MPL-2.0"), F.col("license"))
            .when(F.lower(F.col("license")).like("%bsd 3-clause%"), F.lit("BSD-3-Clause"))
            .when(F.lower(F.col("license")).like("%bsd 2-clause%"), F.lit("BSD-2-Clause"))
            .when((F.lower(F.col("license")).like("%mit%")) & (F.lower(F.col("license")).like("%permission is hereby granted%")), F.lit("MIT"))
            .when(F.lower(F.col("license")).like("%apache license, version 2.0%"), F.lit("Apache-2.0"))
            .when(F.lower(F.col("license")).like("%apache 2%"), F.lit("Apache-2.0"))
            .when((F.lower(F.col("license")).like("%gpl%")) & (F.lower(F.col("license")).like("%3%")), F.lit("GPL-3.0"))
            .when(F.lower(F.col("license")).like("%lgpl%"), F.lit("LGPL"))
            .when(F.lower(F.col("license")).like("%mpl%"), F.lit("MPL-2.0"))
            .otherwise(F.col("license"))
        )
        .select("inventory_id", F.col("normalized_license").alias("license"))
    )
    norm.createOrReplaceTempView("license_normalization_temp")
    spark.sql(
        """
        MERGE INTO software_inventory t
        USING license_normalization_temp s
        ON t.inventory_id = s.inventory_id
        WHEN MATCHED THEN UPDATE SET t.license = s.license, t.updated_at = current_timestamp()
        """
    )

    normalized_count = spark.sql("SELECT COUNT(*) AS c FROM software_inventory WHERE license IS NOT NULL").collect()[0]["c"]
    step_duration = time.time() - license_step_start
    monitor.record_success("license_normalization", step_duration)
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'license_normalization', 'completed', {normalized_count}, {normalized_count}, 0, {step_duration}, NULL,
                '{{"normalized": {normalized_count}}}')
        """
    )
    logger.info(f"✅ License normalization completed: {normalized_count} records")
except Exception as e:
    step_duration = time.time() - license_step_start
    monitor.record_failure("license_normalization", str(e))
    logger.exception("Error during license normalization")
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'license_normalization', 'failed', 0, 0, 1, {step_duration}, '{str(e)[:500]}', NULL)
        """
    )

# --------------------------------------------------------------------------------------
# Step 11: Finalization
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 11: Finalizing Enrichment Process")
logger.info("=" * 80)

final_step_start = time.time()
try:
    spark.sql(
        f"""
        UPDATE software_inventory
        SET 
          enriched = true,
          enrichment_status = CASE WHEN enrichment_error_count > 0 THEN 'completed_with_errors' ELSE 'completed' END,
          last_enrichment_run_id = '{run_id}',
          updated_at = current_timestamp()
        WHERE enrichment_status IN ('pending', 'in_progress')
        """
    )

    summary_row = spark.sql(
        """
        SELECT 
            COUNT(*) as total_records,
            SUM(CASE WHEN cpe_uri IS NOT NULL THEN 1 ELSE 0 END) as cpe_matched,
            SUM(CASE WHEN cve_count > 0 THEN 1 ELSE 0 END) as with_vulnerabilities,
            SUM(CASE WHEN critical_cve_count > 0 THEN 1 ELSE 0 END) as with_critical_vulns,
            SUM(CASE WHEN is_eol = true THEN 1 ELSE 0 END) as eol_software,
            SUM(CASE WHEN oss_status = true THEN 1 ELSE 0 END) as oss_packages,
            SUM(CASE WHEN enrichment_error_count > 0 THEN 1 ELSE 0 END) as records_with_errors,
            SUM(cve_count) as total_cves,
            SUM(critical_cve_count) as total_critical_cves,
            AVG(enrichment_error_count) as avg_errors_per_record
        FROM software_inventory
        WHERE enriched = true
        """
    ).collect()[0]

    logger.info("\n" + "=" * 80)
    logger.info("ENRICHMENT SUMMARY")
    logger.info("=" * 80)
    logger.info(f"Total Records Processed:    {summary_row['total_records']}")
    logger.info(f"CPE Matched:                {summary_row['cpe_matched']}")
    logger.info(f"With Vulnerabilities:       {summary_row['with_vulnerabilities']}")
    logger.info(f"With Critical Vulns:        {summary_row['with_critical_vulns']}")
    logger.info(f"End-of-Life Software:       {summary_row['eol_software']}")
    logger.info(f"OSS Packages:               {summary_row['oss_packages']}")
    logger.info(f"Records with Errors:        {summary_row['records_with_errors']}")
    logger.info(f"Total CVEs:                 {summary_row['total_cves']}")
    logger.info(f"Total Critical CVEs:        {summary_row['total_critical_cves']}")
    logger.info(f"Avg Errors per Record:      {summary_row['avg_errors_per_record']:.2f}")
    logger.info("=" * 80)

    monitor.check_thresholds()

    run_duration = (datetime.now() - run_start_time).total_seconds()
    spark.sql(
        f"""
        INSERT INTO enrichment_audit 
        VALUES ('{run_id}', current_timestamp(), 'pipeline_complete', 'completed', 
                {summary_row['total_records']}, {summary_row['cpe_matched']}, 
                {summary_row['records_with_errors']}, {run_duration}, NULL, 
                '{json.dumps(dict(summary_row.asDict()))}')
        """
    )

    logger.info(f"✅ Pipeline completed in {run_duration:.2f} seconds")
except Exception as e:
    monitor.record_failure("finalization", str(e))
    logger.exception("Error during finalization")

# --------------------------------------------------------------------------------------
# Step 12: Results and analytics (limited output)
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 12: Generating Results and Analytics")
logger.info("=" * 80)

try:
    print("\n📊 ENRICHED INVENTORY - PREVIEW:")
    print("=" * 80)
    df1 = spark.sql(
        """
        SELECT 
            inventory_id,
            discovered_name,
            version,
            latest_version,
            vendor,
            product,
            hostname,
            cpe_uri,
            cve_count as total_cves,
            critical_cve_count,
            high_cve_count,
            medium_cve_count,
            oss_cve_count,
            is_eol,
            eol_date,
            support_status,
            oss_status,
            package_manager,
            license,
            repository_url,
            enrichment_status,
            enrichment_error_count,
            updated_at
        FROM software_inventory
        ORDER BY 
            critical_cve_count DESC NULLS LAST,
            is_eol DESC,
            cve_count DESC NULLS LAST
        """
    )
    display_df(df1, limit=1000)

    print("\n🔴 HIGH RISK SOFTWARE (Critical Vulnerabilities or EOL):")
    print("=" * 80)
    df2 = spark.sql(
        """
        SELECT 
            discovered_name,
            version,
            hostname,
            critical_cve_count,
            cve_count as total_cves,
            is_eol,
            eol_date,
            support_status,
            CASE 
                WHEN critical_cve_count >= 5 AND is_eol = true THEN 'CRITICAL'
                WHEN critical_cve_count >= 5 THEN 'HIGH'
                WHEN is_eol = true THEN 'HIGH'
                ELSE 'MEDIUM'
            END as risk_level
        FROM software_inventory
        WHERE (critical_cve_count > 0 OR is_eol = true)
        ORDER BY 
            CASE 
                WHEN critical_cve_count >= 5 AND is_eol = true THEN 1
                WHEN critical_cve_count >= 5 THEN 2
                WHEN is_eol = true THEN 3
                ELSE 4
            END,
            critical_cve_count DESC
        """
    )
    display_df(df2, limit=500)

    print("\n📦 OPEN SOURCE SOFTWARE SUMMARY:")
    print("=" * 80)
    df3 = spark.sql(
        """
        SELECT 
            discovered_name,
            version,
            latest_version,
            license,
            oss_cve_count,
            repository_url,
            CASE 
                WHEN version = latest_version THEN '✅ Up to date'
                WHEN latest_version IS NOT NULL THEN '⚠️ Update available'
                ELSE '❓ Unknown'
            END as update_status
        FROM software_inventory
        WHERE oss_status = true
        ORDER BY oss_cve_count DESC NULLS LAST
        """
    )
    display_df(df3, limit=500)

    print("\n📈 VULNERABILITY DISTRIBUTION:")
    print("=" * 80)
    df4 = spark.sql(
        """
        SELECT 
            CASE 
                WHEN critical_cve_count > 0 THEN 'Critical'
                WHEN high_cve_count > 0 THEN 'High'
                WHEN medium_cve_count > 0 THEN 'Medium'
                WHEN cve_count > 0 THEN 'Low'
                ELSE 'None'
            END as severity_category,
            COUNT(*) as count,
            ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 2) as percentage
        FROM software_inventory
        GROUP BY 
            CASE 
                WHEN critical_cve_count > 0 THEN 'Critical'
                WHEN high_cve_count > 0 THEN 'High'
                WHEN medium_cve_count > 0 THEN 'Medium'
                WHEN cve_count > 0 THEN 'Low'
                ELSE 'None'
            END
        ORDER BY 
            CASE 
                WHEN severity_category = 'Critical' THEN 1
                WHEN severity_category = 'High' THEN 2
                WHEN severity_category = 'Medium' THEN 3
                WHEN severity_category = 'Low' THEN 4
                ELSE 5
            END
        """
    )
    display_df(df4, limit=100)

    print("\n🏷️ LICENSE COMPLIANCE OVERVIEW:")
    print("=" * 80)
    df5 = spark.sql(
        """
        SELECT 
            COALESCE(license, 'Unknown') as license_type,
            COUNT(*) as package_count
        FROM software_inventory
        WHERE oss_status = true
        GROUP BY license
        ORDER BY package_count DESC
        """
    )
    display_df(df5, limit=100)

    print("\n📋 ENRICHMENT AUDIT TRAIL:")
    print("=" * 80)
    df6 = spark.sql(
        f"""
        SELECT 
            run_timestamp,
            step_name,
            status,
            records_processed,
            records_enriched,
            records_failed,
            ROUND(duration_seconds, 2) as duration_sec,
            error_details
        FROM enrichment_audit
        WHERE run_id = '{run_id}'
        ORDER BY run_timestamp
        """
    )
    display_df(df6, limit=1000)
except Exception:
    logger.warning("Analytics display failed (non-fatal)")

# --------------------------------------------------------------------------------------
# Step 13: Table optimization (Z-ORDER) - best effort
# --------------------------------------------------------------------------------------
logger.info("\n" + "=" * 80)
logger.info("STEP 13: Optimizing Delta Tables (best-effort)")
logger.info("=" * 80)

try:
    spark.sql("OPTIMIZE cpe_cache ZORDER BY (vendor, product, version)")
    spark.sql("OPTIMIZE nvd_cve_data ZORDER BY (last_modified, cve_id)")
    spark.sql("OPTIMIZE software_inventory ZORDER BY (cpe_uri, vendor, product)")
    logger.info("✅ OPTIMIZE ZORDER completed")
except Exception:
    logger.info("OPTIMIZE/ZORDER skipped or not supported in this environment")

# --------------------------------------------------------------------------------------
# Monitoring report
# --------------------------------------------------------------------------------------
print(monitor.generate_report())

logger.info("\n" + "=" * 80)
logger.info("✅ SAM ENRICHMENT PIPELINE V9.0 (Optimized) COMPLETED SUCCESSFULLY")
logger.info("=" * 80)
