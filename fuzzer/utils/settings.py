#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import logging

# Ethereum VM ('homestead', 'byzantium' or 'petersburg')
EVM_VERSION = "byzantium"
# Size of population
POPULATION_SIZE = None
# Number of generations
GENERATIONS = 10
# Global timeout in seconds
GLOBAL_TIMEOUT = 200
# Probability of crossover
PROBABILITY_CROSSOVER = 0.9
# Probability of mutation
PROBABILITY_MUTATION = 0.3
# Maximum number of symbolic execution calls before restting population
MAX_SYMBOLIC_EXECUTION = 10
# Solver timeout in milliseconds
SOLVER_TIMEOUT = 100
# List of attacker accounts
ATTACKER_ACCOUNTS = ["0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"]
# Default gas limit for sending transactions
GAS_LIMIT = 45000000
# Default gas price for sending transactions
GAS_PRICE = 10
# Default account balance
ACCOUNT_BALANCE = 100000000*(10**18)
# Maximum length of individuals
MAX_INDIVIDUAL_LENGTH = 5
# Logging level
LOGGING_LEVEL = logging.INFO
# Block height
BLOCK_HEIGHT = 'latest'
# RPC Host
RPC_HOST = 'localhost'
# RPC Port
RPC_PORT = 8545
# True = Remote fuzzing, False = Local fuzzing
REMOTE_FUZZING = False
# True = Environmental instrumentation enabled, False = Environmental instrumentation disabled
ENVIRONMENTAL_INSTRUMENTATION = True

MUTATE_SNAPSHOT_ENABLE = True

MUTATE_ENERGY_ENABLE = False

TX_GEN = True

MUTATION_NUM = 2

MUTATE_KEY_VAR_WEIGHT = 0.8

MUTATE_KEY_VAR_PUBLISH_WEIGHT = 0.1

PM_LINE = 0.3

PM_ALPHA = 0.4
PM_BELTA = 0.2

PR_MUTATE_SEQ=0.5