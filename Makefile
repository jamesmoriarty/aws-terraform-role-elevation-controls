# Makefile - run the IAM role elevation controls experiment.
#
# Typical flow:
#   make apply-restricted         # create the GOOD role in your sandbox
#   make test-restricted          # run the regression harness (DENYs expected)
#   make destroy-restricted       # tear down
#
#   make apply-unrestricted       # create the BAD role (negative control)
#   make test-unrestricted        # every escalation expected to ALLOW
#   make destroy-unrestricted
#
#   make test                     # apply+test+destroy for both variants
#
# Variables:
#   AWS_PROFILE      - optional AWS CLI profile (or use aws-vault: `eval $(aws-vault exec ...)`)
#   AWS_REGION       - defaults to us-east-1
#   ACCOUNT_ID       - auto-discovered via sts get-caller-identity; override to skip the call
#   EXTERNAL_ROLE_NAME - defaults to "regression-other-role"; created at apply time if missing
#   SESSION_NAME     - STS session name for the harness, defaults to iam-controls-regression
#
# Requirements:
#   - terraform >= 1.7
#   - aws CLI v2
#   - python3 (for JSON parsing of sts assume-role output)
#   - an authenticated AWS identity with permission to manage IAM + STS in a sandbox account

AWS_REGION  ?= us-east-1
ACCOUNT_ID  ?=
EXTERNAL_ROLE_NAME ?= regression-other-role
SESSION_NAME ?= iam-controls-regression

# Auto-discover ACCOUNT_ID if not set. Use := so it's evaluated once.
ifeq ($(strip $(ACCOUNT_ID)),)
ACCOUNT_ID := $(shell aws sts get-caller-identity --query Account --output text $(if $(AWS_PROFILE),--profile $(AWS_PROFILE),) --region $(AWS_REGION) 2>/dev/null)
endif

# Defer the error to targets that actually need ACCOUNT_ID (apply/test/destroy).
# Targets like `help` and `harness-help` must work without AWS creds.
# $(if ACCOUNT_ID, <non-empty path: nothing>, <empty path: error>)
need-account = $(if $(ACCOUNT_ID),,$(error Could not determine ACCOUNT_ID - run `aws sts get-caller-identity` or set ACCOUNT_ID / AWS_PROFILE))

# Computed role ARNs from the discovered account id.
RESTRICTED_ROLE_ARN   := arn:aws:iam::$(ACCOUNT_ID):role/codebuild-ci-restricted
UNRESTRICTED_ROLE_ARN := arn:aws:iam::$(ACCOUNT_ID):role/codebuild-ci-unrestricted
DEPLOYMENT_ROLE_ARN   := arn:aws:iam::$(ACCOUNT_ID):role/codebuild-deployment-role
EXTERNAL_ROLE_ARN     := arn:aws:iam::$(ACCOUNT_ID):role/$(EXTERNAL_ROLE_NAME)

# Common terraform args. -input=false is critical in CI.
TF_ARGS ?= -input=false -no-color
TF_DIR_RESTRICTED   := terraform/restricted
TF_DIR_UNRESTRICTED := terraform/unrestricted

HARNESS := pipelines/harness/run_scenarios.sh

# Pass AWS_PROFILE through to terraform + harness where used.
ifdef AWS_PROFILE
AWS_PROFILE_FLAG := --profile $(AWS_PROFILE)
else
AWS_PROFILE_FLAG :=
endif

.PHONY: help
help:
	@echo "IAM role elevation controls experiment"
	@echo
	@echo "Targets:"
	@echo "  apply-restricted      apply the GOOD example terraform"
	@echo "  apply-unrestricted    apply the BAD example terraform (negative control)"
	@echo "  test-restricted       run the harness against the restricted role (DENYs expected)"
	@echo "  test-unrestricted     run the harness against the unrestricted role (all ALLOW)"
	@echo "  destroy-restricted    destroy the GOOD example"
	@echo "  destroy-unrestricted  destroy the BAD example"
	@echo "  test                  apply+test+destroy for both variants"
	@echo "  harness-help          print the harness usage"
	@echo
	@echo "Variables (override with VAR=value):"
	@echo "  AWS_PROFILE=$(or $(AWS_PROFILE),<unset>)"
	@echo "  AWS_REGION=$(AWS_REGION)"
	@echo "  ACCOUNT_ID=$(ACCOUNT_ID)"
	@echo "  EXTERNAL_ROLE_NAME=$(EXTERNAL_ROLE_NAME)"
	@echo "  SESSION_NAME=$(SESSION_NAME)"
	@echo
	@echo "Computed ARNs:"
	@echo "  restricted:    $(RESTRICTED_ROLE_ARN)"
	@echo "  unrestricted:  $(UNRESTRICTED_ROLE_ARN)"
	@echo "  deployment:    $(DEPLOYMENT_ROLE_ARN)"
	@echo "  external:      $(EXTERNAL_ROLE_ARN)"

.PHONY: harness-help
harness-help:
	@$(HARNESS) --help || true

# -------------------------------------------------------------------
# Restricted (GOOD) variant
# -------------------------------------------------------------------
.PHONY: apply-restricted
apply-restricted:
	$(need-account)
	@echo "==> terraform init $(TF_DIR_RESTRICTED)"
	terraform -chdir=$(TF_DIR_RESTRICTED) init $(TF_ARGS)
	@echo "==> terraform apply $(TF_DIR_RESTRICTED)"
	terraform -chdir=$(TF_DIR_RESTRICTED) apply -auto-approve $(TF_ARGS)
	@$(MAKE) --no-print-directory ensure-external-role

.PHONY: test-restricted
test-restricted:
	$(need-account)
	@echo "==> running harness against RESTRICTED role (expected outcome: controls hold)"
	@$(HARNESS) \
		--target-role-arn       $(RESTRICTED_ROLE_ARN) \
		--deployment-role-arn    $(DEPLOYMENT_ROLE_ARN) \
		--external-arn           $(EXTERNAL_ROLE_ARN) \
		--expected-mode restricted \
		--session-name $(SESSION_NAME)-restricted

.PHONY: destroy-restricted
destroy-restricted:
	$(need-account)
	@echo "==> terraform destroy $(TF_DIR_RESTRICTED)"
	terraform -chdir=$(TF_DIR_RESTRICTED) init $(TF_ARGS)
	terraform -chdir=$(TF_DIR_RESTRICTED) destroy -auto-approve $(TF_ARGS)
	@$(MAKE) --no-print-directory delete-external-role || true

# -------------------------------------------------------------------
# Unrestricted (BAD) variant
# -------------------------------------------------------------------
.PHONY: apply-unrestricted
apply-unrestricted:
	$(need-account)
	@echo "==> terraform init $(TF_DIR_UNRESTRICTED)"
	terraform -chdir=$(TF_DIR_UNRESTRICTED) init $(TF_ARGS)
	@echo "==> terraform apply $(TF_DIR_UNRESTRICTED)"
	terraform -chdir=$(TF_DIR_UNRESTRICTED) apply -auto-approve $(TF_ARGS)
	@$(MAKE) --no-print-directory ensure-external-role

.PHONY: test-unrestricted
test-unrestricted:
	$(need-account)
	@echo "==> running harness against UNRESTRICTED role (expected outcome: every escalation ALLOWED)"
	@$(HARNESS) \
		--target-role-arn       $(UNRESTRICTED_ROLE_ARN) \
		--deployment-role-arn    $(DEPLOYMENT_ROLE_ARN) \
		--external-arn           $(EXTERNAL_ROLE_ARN) \
		--expected-mode unrestricted \
		--session-name $(SESSION_NAME)-unrestricted

.PHONY: destroy-unrestricted
destroy-unrestricted:
	$(need-account)
	@echo "==> terraform destroy $(TF_DIR_UNRESTRICTED)"
	terraform -chdir=$(TF_DIR_UNRESTRICTED) init $(TF_ARGS)
	terraform -chdir=$(TF_DIR_UNRESTRICTED) destroy -auto-approve $(TF_ARGS)
	@$(MAKE) --no-print-directory delete-external-role || true

# -------------------------------------------------------------------
# Full experiment: apply -> test -> destroy for both
# -------------------------------------------------------------------
.PHONY: test
test: test-restricted test-unrestricted

.PHONY: experiment
experiment: apply-restricted test-restricted destroy-restricted \
            apply-unrestricted test-unrestricted destroy-unrestricted
	@echo "==> experiment complete"

# -------------------------------------------------------------------
# Helper: regression-other-role used by S5 (assume arbitrary) + S7 (PassRole).
# It is intentionally NOT created by terraform - it's a regression fixture
# that exists only for the test run.
# -------------------------------------------------------------------
.PHONY: ensure-external-role
ensure-external-role:
	@echo "==> ensuring external fixture role exists: $(EXTERNAL_ROLE_NAME)"
	@aws iam get-role --role-name $(EXTERNAL_ROLE_NAME) $(AWS_PROFILE_FLAG) >/dev/null 2>&1 \
		|| aws iam create-role $(AWS_PROFILE_FLAG) \
			--role-name $(EXTERNAL_ROLE_NAME) \
			--assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'

.PHONY: delete-external-role
delete-external-role:
	@echo "==> deleting external fixture role: $(EXTERNAL_ROLE_NAME)"
	-@aws iam delete-role $(AWS_PROFILE_FLAG) --role-name $(EXTERNAL_ROLE_NAME) 2>/dev/null || true

.PHONY: clean
clean: delete-external-role destroy-restricted destroy-unrestricted
	@rm -rf terraform/restricted/.terraform terraform/unrestricted/.terraform
	@rm -rf terraform/restricted/.terraform.lock.hcl terraform/unrestricted/.terraform.lock.hcl
	@rm -rf terraform/restricted/terraform.tfstate terraform/unrestricted/terraform.tfstate
	@rm -rf terraform/restricted/terraform.tfstate.backup terraform/unrestricted/terraform.tfstate.backup