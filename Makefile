SHELL := bash
.DEFAULT_GOAL := help

.PHONY: help test test-esphome test-luks
help:
	@echo "  test          Run host tests"
	@echo "  test-esphome  Validate ESPHome config"
	@echo "  test-luks     Run LUKS boot test (needs KVM and a TAP device)"

test:
	tests/run.sh

test-esphome:
	tests/esphome_config.sh

test-luks:
	tests/luks/run.sh
