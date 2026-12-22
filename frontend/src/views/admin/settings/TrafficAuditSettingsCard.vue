<template>
  <div class="card">
    <div class="border-b border-gray-100 px-6 py-4 dark:border-dark-700">
      <div class="flex items-center justify-between gap-4">
        <div>
          <h2 class="text-lg font-semibold text-gray-900 dark:text-white">
            {{ t("admin.settings.trafficAudit.title") }}
          </h2>
          <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">
            {{ t("admin.settings.trafficAudit.description") }}
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-sm shrink-0"
          :disabled="loading"
          @click="loadSettings"
        >
          {{ t("common.refresh") }}
        </button>
      </div>
    </div>

    <div class="space-y-5 p-6">
      <div v-if="loading" class="flex items-center gap-2 text-gray-500">
        <div
          class="h-4 w-4 animate-spin rounded-full border-b-2 border-primary-600"
        ></div>
        {{ t("common.loading") }}
      </div>

      <template v-else>
        <!-- Storage status summary -->
        <div
          v-if="status.available"
          class="rounded-lg border border-gray-200 bg-gray-50/70 p-4 text-sm dark:border-dark-700 dark:bg-dark-800/60"
        >
          <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div class="min-w-0 sm:col-span-2">
              <div class="text-xs text-gray-500 dark:text-gray-400">
                {{ t("admin.settings.trafficAudit.auditDir") }}
              </div>
              <div class="mt-0.5 truncate font-mono text-xs text-gray-900 dark:text-gray-100">
                {{ status.audit_dir }}
              </div>
            </div>
            <div>
              <div class="text-xs text-gray-500 dark:text-gray-400">
                {{ t("admin.settings.trafficAudit.node") }}
              </div>
              <div class="mt-0.5 font-mono text-xs text-gray-900 dark:text-gray-100">
                {{ status.node }}
              </div>
            </div>
            <div>
              <div class="text-xs text-gray-500 dark:text-gray-400">
                {{ t("admin.settings.trafficAudit.usage") }}
              </div>
              <div class="mt-0.5 text-xs font-medium text-gray-900 dark:text-gray-100">
                {{
                  t("admin.settings.trafficAudit.usageValue", {
                    count: status.file_count,
                    size: formatBytes(status.total_size),
                  })
                }}
              </div>
            </div>
          </div>
        </div>

        <div
          v-else
          class="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800 dark:border-amber-800/60 dark:bg-amber-900/20 dark:text-amber-200"
        >
          {{ t("admin.settings.trafficAudit.unavailableHint") }}
        </div>

        <!-- Master toggle -->
        <div class="flex items-center justify-between gap-4">
          <div>
            <label class="font-medium text-gray-900 dark:text-white">
              {{ t("admin.settings.trafficAudit.enabled") }}
            </label>
            <p class="mt-0.5 text-sm text-gray-500 dark:text-gray-400">
              {{ t("admin.settings.trafficAudit.enabledHint") }}
            </p>
          </div>
          <Toggle
            v-model="form.enabled"
            data-testid="traffic-audit-enabled-toggle"
          />
        </div>

        <!-- Retention and size limits -->
        <div
          class="grid gap-4 border-t border-gray-100 pt-4 sm:grid-cols-3 dark:border-dark-700"
        >
          <div>
            <label
              for="traffic-audit-retention-days"
              class="mb-1.5 block text-sm font-medium text-gray-700 dark:text-gray-300"
            >
              {{ t("admin.settings.trafficAudit.retentionDays") }}
            </label>
            <input
              id="traffic-audit-retention-days"
              v-model.number="form.retention_days"
              type="number"
              min="0"
              max="36500"
              step="1"
              class="input w-full"
              :aria-invalid="Boolean(errors.retention_days)"
            />
            <p
              v-if="errors.retention_days"
              class="mt-1 text-xs text-red-600 dark:text-red-400"
            >
              {{ errors.retention_days }}
            </p>
            <p v-else class="mt-1 text-xs text-gray-500 dark:text-gray-400">
              {{ t("admin.settings.trafficAudit.retentionDaysHint") }}
            </p>
          </div>

          <div>
            <label
              for="traffic-audit-max-file-size-mb"
              class="mb-1.5 block text-sm font-medium text-gray-700 dark:text-gray-300"
            >
              {{ t("admin.settings.trafficAudit.maxFileSizeMb") }}
            </label>
            <input
              id="traffic-audit-max-file-size-mb"
              v-model.number="form.max_file_size_mb"
              type="number"
              min="0"
              max="1048576"
              step="1"
              class="input w-full"
              :aria-invalid="Boolean(errors.max_file_size_mb)"
            />
            <p
              v-if="errors.max_file_size_mb"
              class="mt-1 text-xs text-red-600 dark:text-red-400"
            >
              {{ errors.max_file_size_mb }}
            </p>
            <p v-else class="mt-1 text-xs text-gray-500 dark:text-gray-400">
              {{ t("admin.settings.trafficAudit.maxFileSizeMbHint") }}
            </p>
          </div>

          <div>
            <label
              for="traffic-audit-max-total-size-gb"
              class="mb-1.5 block text-sm font-medium text-gray-700 dark:text-gray-300"
            >
              {{ t("admin.settings.trafficAudit.maxTotalSizeGb") }}
            </label>
            <input
              id="traffic-audit-max-total-size-gb"
              v-model.number="form.max_total_size_gb"
              type="number"
              min="0"
              max="1048576"
              step="1"
              class="input w-full"
              :aria-invalid="Boolean(errors.max_total_size_gb)"
            />
            <p
              v-if="errors.max_total_size_gb"
              class="mt-1 text-xs text-red-600 dark:text-red-400"
            >
              {{ errors.max_total_size_gb }}
            </p>
            <p v-else class="mt-1 text-xs text-gray-500 dark:text-gray-400">
              {{ t("admin.settings.trafficAudit.maxTotalSizeGbHint") }}
            </p>
          </div>
        </div>

        <div class="flex justify-end pt-2">
          <button
            type="button"
            class="btn btn-primary"
            :disabled="saving"
            data-testid="traffic-audit-save-btn"
            @click="saveSettings"
          >
            {{ saving ? t("common.saving") : t("common.save") }}
          </button>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import Toggle from "@/components/common/Toggle.vue";
import { adminAPI } from "@/api";
import { useAppStore } from "@/stores";
import { extractApiErrorMessage } from "@/utils/apiError";

const { t } = useI18n();
const appStore = useAppStore();

const loading = ref(true);
const saving = ref(false);

const form = reactive({
  enabled: false,
  retention_days: 30,
  max_file_size_mb: 0,
  max_total_size_gb: 0,
});

const status = reactive({
  available: false,
  audit_dir: "",
  node: "",
  file_count: 0,
  total_size: 0,
});

const errors = reactive({
  retention_days: "",
  max_file_size_mb: "",
  max_total_size_gb: "",
});

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit === 0 ? `${Math.trunc(value)} B` : `${value.toFixed(1)} ${units[unit]}`;
}

function validate(): boolean {
  errors.retention_days = "";
  errors.max_file_size_mb = "";
  errors.max_total_size_gb = "";

  if (
    !Number.isInteger(form.retention_days) ||
    form.retention_days < 0 ||
    form.retention_days > 36500
  ) {
    errors.retention_days = t("admin.settings.trafficAudit.retentionDaysError");
  }
  if (
    !Number.isInteger(form.max_file_size_mb) ||
    form.max_file_size_mb < 0 ||
    form.max_file_size_mb > 1048576
  ) {
    errors.max_file_size_mb = t("admin.settings.trafficAudit.maxFileSizeMbError");
  }
  if (
    !Number.isInteger(form.max_total_size_gb) ||
    form.max_total_size_gb < 0 ||
    form.max_total_size_gb > 1048576
  ) {
    errors.max_total_size_gb = t("admin.settings.trafficAudit.maxTotalSizeGbError");
  }

  return !errors.retention_days && !errors.max_file_size_mb && !errors.max_total_size_gb;
}

function applyResponse(data: {
  enabled: boolean;
  retention_days: number;
  max_file_size_mb: number;
  max_total_size_gb: number;
  available: boolean;
  audit_dir: string;
  node: string;
  file_count: number;
  total_size: number;
}): void {
  form.enabled = data.enabled;
  form.retention_days = data.retention_days;
  form.max_file_size_mb = data.max_file_size_mb;
  form.max_total_size_gb = data.max_total_size_gb;
  status.available = data.available;
  status.audit_dir = data.audit_dir;
  status.node = data.node;
  status.file_count = data.file_count;
  status.total_size = data.total_size;
}

async function loadSettings(): Promise<void> {
  loading.value = true;
  try {
    const data = await adminAPI.settings.getTrafficAuditSettings();
    applyResponse(data);
  } catch (error) {
    appStore.showError(
      extractApiErrorMessage(error, t("admin.settings.trafficAudit.loadFailed")),
    );
  } finally {
    loading.value = false;
  }
}

async function saveSettings(): Promise<void> {
  if (!validate()) return;
  saving.value = true;
  try {
    const updated = await adminAPI.settings.updateTrafficAuditSettings({
      enabled: form.enabled,
      retention_days: form.retention_days,
      max_file_size_mb: form.max_file_size_mb,
      max_total_size_gb: form.max_total_size_gb,
    });
    applyResponse(updated);
    appStore.showSuccess(t("admin.settings.trafficAudit.saveSuccess"));
  } catch (error) {
    appStore.showError(
      extractApiErrorMessage(error, t("admin.settings.trafficAudit.saveFailed")),
    );
  } finally {
    saving.value = false;
  }
}

onMounted(() => {
  void loadSettings();
});
</script>
