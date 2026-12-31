# Secure Batch Ingestion Gateway - Architecture

## Data Flow Overview

This prototype classifies and masks data before it is stored. The prototype still keeps a readable copy of each record for its duplicate check (see Known limits in the README).

### 1. Ingestion Stage
- **Input**: CSV or raw text via the React frontend.
- **Parsing**: Standard headers are detected, and UUIDs are generated for tracking.

### 2. AI Classification (Gemini)
- The raw data sample is sent to the Gemini API.
- The model identifies fields containing PII (SSN, CUSID, Addresses, etc.).
- A classification map is returned to the client to guide the masking logic.

### 3. Cryptographic Masking Engine
- **Hashing**: Sensitive fields are hashed using SHA-256 or SHA-512 with a unique user-provided salt.
- **Tokenization**: A short token (the first 8 hex characters of an MD5 of the value and the user salt) identifies each sensitive value.
- **Masking**: Display layers use character masking (e.g., `***-**-1234`).

### 4. Persistence Layer (Firebase)
- **Firestore**: Masked data and audit logs are stored.
- **Security Rules**: Any signed-in user with a verified email can read, create and delete records and audit entries. New documents are checked for required fields. There are no per-owner restrictions.

## Architecture Diagram (Mermaid)

```mermaid
graph TD
    Input[Raw Data Input] --> AI[Gemini Classification]
    AI --> Logic{Masking Logic}
    Logic -->|Sensitive| Hash[Cryptographic Hashing]
    Logic -->|Non-Sensitive| Store[Direct Storage]
    Hash --> Vault[(Secure Firestore Vault)]
    Store --> Vault
    Vault --> Audit[Audit Logging]
```
