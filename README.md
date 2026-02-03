# 4-Party Asynchronous One-Time Pad Protocol

A cryptographic protocol implementation for secure multiparty communication using paired bidirectional index allocation.

**Author**: Krish Kuchroo
**Course**: Applied Cryptography Spring 2026

## Overview

This project implements a novel 4-party One-Time Pad (OTP) protocol that enables perfect secrecy in asynchronous communication systems. The protocol partitions parties into pairs sharing pad segments, with each partner moving through indices in opposite directions.

## Quick Start

```bash
# Run demo
python kuchroo-4-protocol.py --demo

# Run tests
python kuchroo-4-testing.py --pads 1000 --delay 10 --trials 1000

# Verify security properties
python kuchroo-4-testing.py --verify-all

# Run adversarial worst-case analysis
python kuchroo-4-testing.py --verify-adversarial
```

## Project Structure

```
Project1_otp/
├── kuchroo-4-protocol.py   # Core protocol implementation
├── kuchroo-4-testing.py    # Testing framework and evaluation
├── requirements.txt        # Dependencies
├── README.md               # This file
└── DOCUMENTATION.md        # In-depth documentation
```

## Requirements

- Python 3.8+
- No external dependencies (uses standard library only)

## Key Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `-n, --pads` | Number of pads (must be even) | 1000 |
| `-d, --delay` | Max undelivered messages | 10 |
| `-t, --trials` | Number of test trials | 1000 |
| `-s, --scenario` | Test scenario (S.1, S.2, S.4, all) | all |

## Verification Options

| Option | Description |
| ------ | ----------- |
| `--verify-security` | Verify no pad index is reused |
| `--verify-bounds` | Verify waste stays within bounds |
| `--verify-isolation` | Verify pair index isolation |
| `--verify-adversarial` | Adversarial worst-case analysis |
| `--verify-all` | Run all verification tests |

## Test Scenarios

- **S.1**: Single party sends until safety threshold
- **S.2**: Two parties alternate sending
- **S.4**: All four parties send with random selection

## Security Properties

- Perfect secrecy via one-time pad encryption
- No pad index reuse (verified through testing)
- Bounded message delay handling
- Pair isolation guarantees

## License

Academic use - Applied Cryptography Spring 2026