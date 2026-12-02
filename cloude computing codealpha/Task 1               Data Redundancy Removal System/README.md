# Data Redundancy Removal System

A Python system that checks new data before it enters a database. It classifies every incoming record as **unique**, **duplicate**, **near-duplicate** or **false positive**, and appends **only unique, verified records** to the (cloud) database.

## Objectives and How They Are Met

| Objective | How it is implemented |
|---|---|
| Identify and classify data as redundant or false positive | `classifier.py` assigns one of four statuses to every record |
| Validate new data against existing data | Each record is validated, then compared with stored data (hash, email, phone, similarity) |
| Prevent duplicates from entering the cloud database | Records that are not `UNIQUE` are never written to the database |
| Append only unique and verified entries | `main.py` calls `db.append()` only when the status is `UNIQUE` |
| Keep the database accurate and efficient | Normalization, hash and dictionary indexes (O(1) lookups), domain-based comparison for near-duplicates |

## Classification

| Status | Meaning | Action |
|---|---|---|
| `UNIQUE` | Valid and not found in the database | Added to the database |
| `DUPLICATE` | Same record, same email, or same phone number already stored | Rejected |
| `NEAR_DUPLICATE` | Very similar (90% or more) to a stored record, e.g. a spelling variation | Rejected and logged for review |
| `FALSE_POSITIVE` | Invalid or fake data: missing fields, bad email or phone, placeholders like `test` or `asdf` | Rejected |

## How It Works

```
Incoming record
      |
      v
1. Validate ----------- fails --------> FALSE_POSITIVE
      | passes
      v
2. Normalize (lowercase, trim, phone to last 10 digits)
      |
      v
3. Exact fingerprint (SHA-256) exists? -- yes --> DUPLICATE
      | no
      v
4. Email or phone already stored? ------ yes --> DUPLICATE
      | no
      v
5. 90%+ similar to a stored record? ---- yes --> NEAR_DUPLICATE
      | no
      v
   UNIQUE --> appended to the database
```

## Project Structure

```
.
├── main.py             # Runs the whole process and prints the report
├── validator.py        # Validation rules (detects false positives)
├── normalizer.py       # Standardizes records and creates SHA-256 fingerprints
├── classifier.py       # Classifies records against the database
├── database.py         # Simulated cloud database with fast indexes
├── incoming_data.csv   # Sample incoming data (15 records)
├── test_system.py      # 13 unit tests
└── README.md
```

Running the system also creates:
- `cloud_database.json`: the database (only unique, verified records)
- `rejected_log.csv`: every rejected record with its status and reason

## Concepts Used

| Concept | Where it is used |
|---|---|
| Data validation | Regular expressions and rules in `validator.py` |
| Hashing | SHA-256 fingerprints for exact duplicate detection |
| Data normalization | Case, spacing and phone formats in `normalizer.py` |
| Fuzzy matching | `difflib.SequenceMatcher` for near-duplicates |
| Indexing | Dictionaries for email, phone, hash and domain lookups |
| File handling | CSV input, JSON database, CSV rejection log |
| Safe saving | Write to a temp file, then `os.replace()` so the database is never half-written |
| Unit testing | `unittest` |

## How to Run

1. Make sure Python 3 is installed (no extra libraries needed):
   ```bash
   python --version
   ```
2. Run the system on the sample data:
   ```bash
   python main.py
   ```
3. To process your own file, use a CSV with the columns `name,email,phone`:
   ```bash
   python main.py my_data.csv
   ```
4. Run the tests:
   ```bash
   python -m unittest test_system -v
   ```

## Sample Output

**First run** (empty database):

```
Row  Status          Name              Reason
------------------------------------------------------------------------------
1    UNIQUE          Rahul Sharma      new verified record
2    UNIQUE          Priya Nair        new verified record
3    DUPLICATE       Rahul Sharma      exact duplicate of record #1
4    DUPLICATE       Priya Nair        exact duplicate of record #2
5    UNIQUE          Amit Verma        new verified record
6    DUPLICATE       Amit Verma        phone number already exists in record #3
7    UNIQUE          Sneha Reddy       new verified record
8    NEAR_DUPLICATE  Sneha Reddi       91% similar to record #4 (Sneha Reddy, sneha.reddy@gmail.com)
9    FALSE_POSITIVE  test              placeholder name; placeholder email; placeholder phone
10   FALSE_POSITIVE  Kiran Kumar       invalid email format
11   FALSE_POSITIVE  (blank)           missing name
12   FALSE_POSITIVE  Divya Rao         invalid phone length
13   UNIQUE          Vikram Singh      new verified record
14   FALSE_POSITIVE  asdf              placeholder name; placeholder email; placeholder phone
15   UNIQUE          Meena Iyer        new verified record

========================================
              SUMMARY
========================================
Records received        : 15
Added (unique/verified) : 6
Rejected duplicates     : 3
Rejected near-duplicates: 1
Rejected false positives: 5
Database size           : 0 -> 6
========================================
```

**Second run** with the same file: nothing is added and the database stays at 6 records, which shows that duplicates cannot enter the database.

```
Records received        : 15
Added (unique/verified) : 0
Rejected duplicates     : 9
Rejected near-duplicates: 1
Rejected false positives: 5
Database size           : 6 -> 6
```

## Design Decisions

- **Same email or same phone means the same contact.** Records sharing either value are treated as duplicates, even if the name differs.
- **Near-duplicates are rejected, not merged.** They are written to `rejected_log.csv` so a person can review them. Change `NEAR_THRESHOLD` in `classifier.py` to make matching stricter (closer to 1.0) or looser.
- **Near-duplicate checks only compare records with the same email domain.** This keeps the check fast as the database grows.
- **Duplicates inside the same file are caught too**, because each unique record is added to the database immediately and the next record is checked against it.

## Using a Real Cloud Database

`database.py` simulates the cloud with a JSON file. To use a real service (Firebase, MongoDB Atlas, DynamoDB, etc.), keep the same methods (`find_by_hash`, `find_by_email`, `find_by_phone`, `records_in_domain`, `append`, `commit`, `count`) and replace the code inside them with calls to that service. Nothing else needs to change. For best results, create unique indexes on `email`, `phone` and `fingerprint` in the cloud database, so it also blocks duplicates on its own side.

## Author

Md Chinna Mahaboob
