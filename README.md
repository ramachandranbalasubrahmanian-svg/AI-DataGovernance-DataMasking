# Secure Batch Ingestion Gateway 

A prototype on synthetic data, separate from my FICO work: a batch data processing system designed for secure ingestion, PII classification, and cryptographic masking of sensitive data streams.

## Features

- **Gemini-Powered PII Discovery**: Automated sensitive field classification using AI.
- **Firestore security rules**: Default deny, a verified-email check, and required-field checks on new documents.
- **Deterministic Masking**: Cryptographic hashing (SHA-256/SHA-512) with system-level and user-level salt/pepper sequences.
- **Content Integrity**: Automated duplicate detection using base64 content signatures.
- **Audit Trails**: An audit log of batch operations.

## Known limits

- The duplicate check stores a base64 copy of each raw record beside its hashes, so the stored data can be reversed.
- The audit log can be deleted by any signed-in user.
- The Firebase project settings in `firebase-applet-config.json` are public, and the rules let any signed-in user with a verified email read and delete all records.

## Architecture

- **Frontend**: React (Vite) + Framer Motion + Tailwind CSS.
- **Backend Proxy**: Express.js for handling cryptographic operations (the pepper stays on the server).
- **Storage**: Firebase Firestore with access rules.
- **Authentication**: Firebase Authentication (Google OAuth).

## Setup

1. **Environment Variables**:
   Copy `.env.example` to `.env` and provide your secrets.
   ```bash
   GEMINI_API_KEY=your_key
   SYSTEM_PEPPER=your_pepper
   ```

2. **Firebase Configuration**:
   Ensure `firebase-applet-config.json` is populated with your Firebase project details.

3. **Install Dependencies**:
   ```bash
   npm install
   ```

4. **Run Development Server**:
   ```bash
   npm run dev
   ```

## Security Best Practices Implemented

If no pepper is set, the server uses a placeholder. This is a prototype, not a hardened service.

- **Keys**: in this prototype Gemini is called from the browser; only the pepper stays on the server.
- **Verified Operations**: Sign-in is restricted to verified email addresses.
- **Schema Enforcement**: Firestore rules check the required fields and their types on every new document.
- **Deterministic Hashing**: The same value always maps to the same hash when the salt and pepper are the same, so hashed fields can be joined and counted. See Known limits: a readable copy is still stored.
