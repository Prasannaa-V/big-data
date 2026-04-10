# Cloud Deployment Architecture — Future Scope

> This document outlines how the Autonomous Cyber-Defense System can be deployed to
> cloud infrastructure for enterprise-scale throughput, addressing the local hardware
> limitations identified in the project analysis.

## 1. Local vs Cloud: Performance Comparison

| Metric | Local (6-8 cores, 16GB RAM) | Cloud (Managed Services) |
|--------|-----|-------|
| **Kafka throughput** | ~5,000–10,000 events/sec | 100,000+ events/sec (partitioned) |
| **Spark processing** | 1 executor, limited parallelism | 10+ executors, auto-scaled |
| **Storage** | SSD, ~50GB | Virtually unlimited (S3/GCS/ADLS) |
| **Fault tolerance** | Single machine, no HA | Multi-AZ, automatic failover |
| **Cost** | Hardware cost only | Pay-per-use, ~$500–2000/month |

## 2. AWS Deployment Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        AWS Cloud (VPC)                              │
│                                                                     │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────────┐   │
│  │  Security     │    │  Amazon MSK  │    │  Amazon EMR /        │   │
│  │  Data Sources │───▶│  (Managed    │───▶│  Databricks          │   │
│  │  (EC2/Lambda) │    │   Kafka)     │    │  (Managed Spark)     │   │
│  └──────────────┘    │              │    │                      │   │
│                      │  Topics:     │    │  Stream Processor    │   │
│                      │  - events    │    │  Feature Extraction  │   │
│                      │  - alerts    │◀───│  Intrusion Detection │   │
│                      │  - mitig     │    │  ML Detection (IF)   │   │
│                      │  - hitl      │    │  Confidence Scoring  │   │
│                      │  - audit     │    └──────────────────────┘   │
│                      └──────┬───────┘                               │
│                             │                                       │
│                    ┌────────┴────────┐                               │
│                    ▼                 ▼                               │
│  ┌──────────────────────┐ ┌──────────────────────┐                  │
│  │  ECS Fargate         │ │  Amazon OpenSearch    │                  │
│  │  (Mitigation Service)│ │  (Alert Storage &     │                  │
│  │  - Playbook Engine   │ │   Dashboard)          │                  │
│  │  - HITL Monitor      │ │                       │                  │
│  │  - Enforcement       │ │  Amazon CloudWatch    │                  │
│  └──────────────────────┘ │  (Monitoring)         │                  │
│                           └───────────────────────┘                  │
│                                                                     │
│  ┌──────────────────────┐ ┌──────────────────────┐                  │
│  │  Amazon S3           │ │  AWS WAF / Shield     │                  │
│  │  (Audit Logs,        │ │  (Enforcement Layer)  │                  │
│  │   Checkpoints,       │ │  - IP Blocklists      │                  │
│  │   ML Model Storage)  │ │  - Rate Limiting      │                  │
│  └──────────────────────┘ └──────────────────────┘                  │
└─────────────────────────────────────────────────────────────────────┘
```

### AWS Service Mapping

| System Component | AWS Service | Configuration |
|-----------------|-------------|---------------|
| Kafka Broker | **Amazon MSK** | 3 brokers, kafka.m5.large, 3 AZs |
| Spark Processing | **Amazon EMR** or **Databricks** | 1 master + 3 core nodes (m5.xlarge) |
| Mitigation Service | **ECS Fargate** | 2 tasks, auto-scaling |
| Dashboard | **ECS Fargate** + **ALB** | 2 tasks behind load balancer |
| Audit Storage | **Amazon S3** + **OpenSearch** | S3 for raw logs, OpenSearch for search |
| ML Model Store | **Amazon S3** | Versioned model artifacts |
| Enforcement | **AWS WAF** + **AWS Shield** | IP sets, rate-based rules |
| Checkpoints | **Amazon S3** (EMRFS) | Spark checkpoint location |

### Estimated Monthly Cost (Medium Scale)

| Resource | Specification | Monthly Cost |
|----------|--------------|-------------|
| MSK (3 brokers) | kafka.m5.large | ~$450 |
| EMR (1+3 nodes) | m5.xlarge | ~$600 |
| ECS Fargate (4 tasks) | 1 vCPU, 2GB RAM | ~$120 |
| S3 Storage | 100GB | ~$3 |
| OpenSearch | t3.medium.search | ~$75 |
| Data Transfer | ~500GB/month | ~$45 |
| **Total** | | **~$1,300/month** |

## 3. Azure Deployment Architecture

| System Component | Azure Service | Notes |
|-----------------|--------------|-------|
| Kafka Broker | **Azure Event Hubs** (Kafka protocol) | Standard tier, 10 TUs |
| Spark Processing | **Azure HDInsight** or **Azure Databricks** | Standard D4s_v3 nodes |
| Mitigation Service | **Azure Container Instances** or **AKS** | 2 replicas |
| Dashboard | **Azure App Service** | B2 tier |
| Audit Storage | **Azure Blob Storage** + **Azure Data Explorer** | Hot/Cool tiers |
| Enforcement | **Azure Front Door WAF** | Custom rules for IP blocking |

## 4. GCP Deployment Architecture

| System Component | GCP Service | Notes |
|-----------------|-------------|-------|
| Kafka Broker | **Confluent Cloud on GCP** or **Pub/Sub** | 3 CKU cluster |
| Spark Processing | **Google Cloud Dataproc** | 1 master + 3 workers (n1-standard-4) |
| Mitigation Service | **Cloud Run** or **GKE** | Auto-scaling |
| Dashboard | **Cloud Run** | Managed containers |
| Audit Storage | **Google Cloud Storage** + **BigQuery** | Columnar analysis |
| Enforcement | **Cloud Armor** | Security policies |

## 5. Scaling Considerations

### Horizontal Scaling Strategies

1. **Kafka Partitioning**: Increase `security_events` topic partitions to match
   the number of Spark executor cores. Key by `src_ip` for consistent routing.

2. **Spark Executor Auto-Scaling**: Use EMR managed scaling or Databricks
   autoscaling clusters. Set min=2, max=10 executors based on event backlog.

3. **Mitigation Consumer Groups**: Deploy multiple mitigation service replicas
   in the same Kafka consumer group for parallel mitigation processing.

4. **ML Model Serving**: For high throughput, deploy the Isolation Forest model
   as a separate microservice (e.g., on SageMaker or Vertex AI) rather than
   in-process within Spark.

### High Availability

- **Kafka**: Multi-AZ deployment with replication factor 3
- **Spark**: YARN resource manager with node health monitoring
- **Mitigation Service**: Multiple replicas behind a load balancer
- **Checkpoints**: S3/GCS with versioning for recovery

### Data Retention

| Data Type | Retention | Storage Tier |
|-----------|----------|-------------|
| Raw Security Events | 7 days in Kafka, 90 days in S3 | Hot → Cool |
| Alerts | 30 days in Kafka, 1 year in S3 | Hot → Archive |
| Audit Logs | Indefinite in S3 | Cool → Archive |
| ML Training Data | Rolling 30-day window | Hot |

## 6. Migration Path

### Phase 1: Lift and Shift (Week 1-2)
- Deploy Kafka and Spark to managed services
- Docker containers → ECS/AKS/Cloud Run
- Local files → S3/Blob Storage

### Phase 2: Cloud-Native Optimization (Week 3-4)
- Replace file-based enforcement with WAF API integration
- Add CloudWatch/Stackdriver alerting
- Implement auto-scaling policies

### Phase 3: Advanced Features (Week 5+)
- Deploy ML model to SageMaker/Vertex AI for low-latency serving
- Add cross-region replication for disaster recovery
- Implement data lake for long-term threat intelligence
