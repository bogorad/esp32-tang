SHELL := bash
.DEFAULT_GOAL := help

.PHONY: help test test-esphome
help:
	@echo "  test          Run host tests"
	@echo "  test-esphome  Validate ESPHome config"

test:
	tests/run.sh

test-esphome:
	tests/esphome_config.sh
