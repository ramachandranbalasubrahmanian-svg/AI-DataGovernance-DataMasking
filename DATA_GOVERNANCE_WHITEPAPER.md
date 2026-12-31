# Data Governance 2.0: AI-Powered Autonomous Masking

Design note for a prototype on synthetic data. Nothing in it was measured in production.

*Using Gemini to classify PII at ingestion*

## 1. Executive Summary
In an era of escalating data breach costs and stringent regulatory frameworks (GDPR, CCPA, HIPAA), the "Secure Batch Ingestion Gateway" represents a fundamental shift in how organizations handle sensitive information. By integrating Large Language Models (LLMs) directly into the ingestion pipeline, we move from reactive compliance to **proactive data governance**.

## 2. The Core Problem: The Latency of Manual Governance
Traditional data governance often relies on static maps and manual classification. As data velocity increases:
- **PII Leakage**: New sensitive fields are missed in unstructured data.
- **Human Error**: Developers incorrectly flag fields, leading to accidental storage of raw data.
- **Scaling Bottlenecks**: Manual reviews stall business-critical data flows.

## 3. The Innovation: AI-Driven Semantic Classification
The Gateway utilizes the **Gemini** model to perform real-time semantic analysis on incoming data streams. 

### How it works:
1. **Dynamic Schema Discovery**: The AI analyzes headers and sample row data to understand the *context* of the field, not just its name (e.g., identifying that "USR_UUID_TRANS_01" contains customer identifiers).
2. **Confidence Grading**: Every field is assigned a sensitivity score and a confidence rating.
3. **Automated Policy Mapping**: Fields classified as PII are automatically routed to the Cryptographic Masking Engine.

## 4. Technical Architecture
The design has three layers:

### Layer 1: Cryptographic Segmentation
- **SHA-256/512 Hashing**: Converts identifiers into deterministic hashes.
- **User-Defined Salts**: Each hash combines the value with a user salt and a server-side pepper. In this prototype the user salt is stored with each record and a readable copy is kept for the duplicate check, so a database compromise would expose the data.

### Layer 2: Tokenization & Masking
- **Tokenization**: Replaces original data with unique identifiers for internal processing.
- **Character Masking**: Selective masking (e.g., `***-**-1234`) ensures usability for support teams without exposing the full PII.

### Layer 3: Governance Ledger
- Every transaction is logged in an **Audit Ledger** within Firebase Firestore.
- **Batch limit**: A batch of more than three new records is blocked with an alert. The approval step for larger batches is not wired up in this prototype.

## 5. Driving Value for Data Leaders
- **Reduced Risk**: PII is hashed before storage. In this prototype a readable copy is still kept for the duplicate check.
- **Regulatory Readiness**: Automated audit trails provide instant artifacts for compliance officers.
