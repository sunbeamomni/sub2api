<template>
  <div class="card">
    <div class="border-b border-gray-100 px-6 py-4 dark:border-dark-700">
      <div class="flex items-center justify-between gap-4">
        <div>
          <h2 class="text-lg font-semibold text-gray-900 dark:text-white">
            {{ t("admin.settings.serverLog.title") }}
          </h2>
          <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">
            {{ t("admin.settings.serverLog.description") }}
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary btn-sm shrink-0"
          :disabled="loading"
          @click="loadAll"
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
        <div
          v-if="!filesInfo.enabled"
          class="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800 dark:border-amber-800/60 dark:bg-amber-900/20 dark:text-amber-200"
        >
          {{ t("admin.settings.serverLog.fileOutputDisabled") }}
        </div>

        <template v-else>
          <!-- Summary strip -->
          <div
            class="rounded-lg border border-gray-200 bg-gray-50/70 p-4 text-sm dark:border-dark-700 dark:bg-dark-800/60"
          >
            <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div class="min-w-0 sm:col-span-2">
                <div class="text-xs text-gray-500 dark:text-gray-400">
                  {{ t("admin.settings.serverLog.logDir") }}
                </div>
                <div class="mt-0.5 truncate font-mono text-xs text-gray-900 dark:text-gray-100">
                  {{ filesInfo.log_dir }}
                </div>
              </div>
              <div>
                <div class="text-xs text-gray-500 dark:text-gray-400">
                  {{ t("admin.settings.serverLog.fileCount") }}
                </div>
                <div class="mt-0.5 text-xs font-medium text-gray-900 dark:text-gray-100">
                  {{ filesInfo.file_count }}
                </div>
              </div>
              <div>
                <div class="text-xs text-gray-500 dark:text-gray-400">
                  {{ t("admin.settings.serverLog.totalSize") }}
                </div>
                <div class="mt-0.5 text-xs font-medium text-gray-900 dark:text-gray-100">
                  {{ formatBytes(filesInfo.total_size) }}
                </div>
              </div>
            </div>
            <p class="mt-3 text-xs text-gray-500 dark:text-gray-400">
              {{
                t("admin.settings.serverLog.rotationSummary", {
                  maxSizeMb: filesInfo.rotation_max_size_mb,
                  maxBackups: filesInfo.rotation_max_backups,
                  maxAgeDays: filesInfo.rotation_max_age_days,
                })
              }}
            </p>
          </div>

          <!-- Automatic cleanup settings -->
          <div class="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                for="server-log-retention-days"
                class="mb-1.5 block text-sm font-medium text-gray-700 dark:text-gray-300"
              >
                {{ t("admin.settings.serverLog.retentionDays") }}
              </label>
              <input
                id="server-log-retention-days"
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
                {{ t("admin.settings.serverLog.retentionDaysHint") }}
              </p>
            </div>

            <div>
              <label
                for="server-log-max-total-size-gb"
                class="mb-1.5 block text-sm font-medium text-gray-700 dark:text-gray-300"
              >
                {{ t("admin.settings.serverLog.maxTotalSizeGb") }}
              </label>
              <input
                id="server-log-max-total-size-gb"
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
                {{ t("admin.settings.serverLog.maxTotalSizeGbHint") }}
              </p>
            </div>
          </div>

          <div class="flex justify-end">
            <button
              type="button"
              class="btn btn-primary"
              :disabled="saving"
              data-testid="server-log-save-btn"
              @click="saveSettings"
            >
              {{ saving ? t("common.saving") : t("common.save") }}
            </button>
          </div>

          <!-- Manual cleanup controls -->
          <div class="border-t border-gray-100 pt-4 dark:border-dark-700">
            <h3 class="text-sm font-medium text-gray-900 dark:text-white">
              {{ t("admin.settings.serverLog.manualCleanupTitle") }}
            </h3>
            <div class="mt-3 flex flex-wrap items-end gap-3">
              <div>
                <label
                  for="server-log-cleanup-mode"
                  class="mb-1 block text-xs text-gray-500 dark:text-gray-400"
                >
                  {{ t("admin.settings.serverLog.cleanupMode") }}
                </label>
                <select
                  id="server-log-cleanup-mode"
                  v-model="cleanupMode"
                  class="input w-44"
                >
                  <option value="by_days">
                    {{ t("admin.settings.serverLog.cleanupModeByDays") }}
                  </option>
                  <option value="by_count">
                    {{ t("admin.settings.serverLog.cleanupModeByCount") }}
                  </option>
                </select>
              </div>
              <div>
                <label
                  for="server-log-cleanup-value"
                  class="mb-1 block text-xs text-gray-500 dark:text-gray-400"
                >
                  {{
                    cleanupMode === "by_days"
                      ? t("admin.settings.serverLog.cleanupDaysLabel")
                      : t("admin.settings.serverLog.cleanupCountLabel")
                  }}
                </label>
                <input
                  id="server-log-cleanup-value"
                  v-model.number="cleanupValue"
                  type="number"
                  min="1"
                  step="1"
                  class="input w-28"
                />
              </div>
              <button
                type="button"
                class="btn btn-danger"
                :disabled="cleaning || !Number.isInteger(cleanupValue) || cleanupValue < 1"
                data-testid="server-log-cleanup-btn"
                @click="confirmOpen = true"
              >
                {{
                  cleaning
                    ? t("admin.settings.serverLog.cleaning")
                    : t("admin.settings.serverLog.cleanupButton")
                }}
              </button>
            </div>
            <p class="mt-2 text-xs text-gray-500 dark:text-gray-400">
              {{
                cleanupMode === "by_days"
                  ? t("admin.settings.serverLog.cleanupByDaysHint", {
                      value: cleanupValue,
                    })
                  : t("admin.settings.serverLog.cleanupByCountHint", {
                      value: cleanupValue,
                    })
              }}
            </p>
          </div>

          <!-- File list -->
          <details
            v-if="filesInfo.files.length > 0"
            class="rounded-lg border border-gray-200 dark:border-dark-700"
          >
            <summary
              class="cursor-pointer px-4 py-2.5 text-sm font-medium text-gray-700 dark:text-gray-300"
            >
              {{
                t("admin.settings.serverLog.filesListTitle", {
                  count: filesInfo.files.length,
                })
              }}
            </summary>
            <div class="overflow-x-auto border-t border-gray-200 dark:border-dark-700">
              <table class="min-w-full divide-y divide-gray-200 text-xs dark:divide-dark-700">
                <thead class="bg-gray-50 dark:bg-dark-800">
                  <tr>
                    <th class="px-4 py-2 text-left font-medium text-gray-500">
                      {{ t("admin.settings.serverLog.colName") }}
                    </th>
                    <th class="px-4 py-2 text-right font-medium text-gray-500">
                      {{ t("admin.settings.serverLog.colSize") }}
                    </th>
                    <th class="px-4 py-2 text-right font-medium text-gray-500">
                      {{ t("admin.settings.serverLog.colModTime") }}
                    </th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-gray-100 dark:divide-dark-700">
                  <tr v-for="file in filesInfo.files" :key="file.name">
                    <td class="px-4 py-2 font-mono text-gray-900 dark:text-gray-100">
                      <span>{{ file.name }}</span>
                      <span
                        v-if="file.active"
                        class="ml-2 rounded bg-emerald-100 px-1.5 py-0.5 font-sans text-[10px] font-medium text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300"
                      >
                        {{ t("admin.settings.serverLog.activeBadge") }}
                      </span>
                    </td>
                    <td class="px-4 py-2 text-right text-gray-600 dark:text-gray-300">
                      {{ formatBytes(file.size) }}
                    </td>
                    <td class="px-4 py-2 text-right text-gray-500 dark:text-gray-400">
                      {{ formatTime(file.mod_time) }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </details>
        </template>
      </template>
    </div>

    <ConfirmDialog
      :show="confirmOpen"
      :title="t('admin.settings.serverLog.cleanupConfirmTitle')"
      :message="
        cleanupMode === 'by_days'
          ? t('admin.settings.serverLog.cleanupByDaysHint', { value: cleanupValue })
          : t('admin.settings.serverLog.cleanupByCountHint', { value: cleanupValue })
      "
      :danger="true"
      @confirm="runManualCleanup"
      @cancel="confirmOpen = false"
    />
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import ConfirmDialog from "@/components/common/ConfirmDialog.vue";
import { adminAPI } from "@/api";
import type { ServerLogFileInfo } from "@/api/admin/settings";
import { useAppStore } from "@/stores";
import { extractApiErrorMessage } from "@/utils/apiError";

const { t } = useI18n();
const appStore = useAppStore();

const loading = ref(true);
const saving = ref(false);
const cleaning = ref(false);
const confirmOpen = ref(false);
const cleanupMode = ref<"by_days" | "by_count">("by_days");
const cleanupValue = ref(7);

const form = reactive({
  retention_days: 0,
  max_total_size_gb: 0,
});

const errors = reactive({
  retention_days: "",
  max_total_size_gb: "",
});

const filesInfo = reactive<{
  log_dir: string;
  enabled: boolean;
  file_count: number;
  total_size: number;
  rotation_max_size_mb: number;
  rotation_max_backups: number;
  rotation_max_age_days: number;
  files: ServerLogFileInfo[];
}>({
  log_dir: "",
  enabled: false,
  file_count: 0,
  total_size: 0,
  rotation_max_size_mb: 0,
  rotation_max_backups: 0,
  rotation_max_age_days: 0,
  files: [],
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

function formatTime(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleString();
}

function validate(): boolean {
  errors.retention_days = "";
  errors.max_total_size_gb = "";
  if (
    !Number.isInteger(form.retention_days) ||
    form.retention_days < 0 ||
    form.retention_days > 36500
  ) {
    errors.retention_days = t("admin.settings.serverLog.retentionDaysError");
  }
  if (
    !Number.isInteger(form.max_total_size_gb) ||
    form.max_total_size_gb < 0 ||
    form.max_total_size_gb > 1048576
  ) {
    errors.max_total_size_gb = t("admin.settings.serverLog.maxTotalSizeGbError");
  }
  return !errors.retention_days && !errors.max_total_size_gb;
}

async function loadAll(): Promise<void> {
  loading.value = true;
  try {
    const [settings, files] = await Promise.all([
      adminAPI.settings.getServerLogSettings(),
      adminAPI.settings.getServerLogFiles(),
    ]);
    form.retention_days = settings.retention_days;
    form.max_total_size_gb = settings.max_total_size_gb;
    filesInfo.log_dir = files.log_dir;
    filesInfo.enabled = files.enabled;
    filesInfo.file_count = files.file_count;
    filesInfo.total_size = files.total_size;
    filesInfo.rotation_max_size_mb = files.rotation_max_size_mb;
    filesInfo.rotation_max_backups = files.rotation_max_backups;
    filesInfo.rotation_max_age_days = files.rotation_max_age_days;
    filesInfo.files = files.files ?? [];
  } catch (error) {
    appStore.showError(
      extractApiErrorMessage(error, t("admin.settings.serverLog.loadFailed")),
    );
  } finally {
    loading.value = false;
  }
}

async function saveSettings(): Promise<void> {
  if (!validate()) return;
  saving.value = true;
  try {
    const updated = await adminAPI.settings.updateServerLogSettings({
      retention_days: form.retention_days,
      max_total_size_gb: form.max_total_size_gb,
    });
    form.retention_days = updated.retention_days;
    form.max_total_size_gb = updated.max_total_size_gb;
    appStore.showSuccess(t("admin.settings.serverLog.saveSuccess"));
  } catch (error) {
    appStore.showError(
      extractApiErrorMessage(error, t("admin.settings.serverLog.saveFailed")),
    );
  } finally {
    saving.value = false;
  }
}

async function runManualCleanup(): Promise<void> {
  confirmOpen.value = false;
  cleaning.value = true;
  try {
    const res = await adminAPI.settings.cleanupServerLogFiles({
      mode: cleanupMode.value,
      value: cleanupValue.value,
    });
    appStore.showSuccess(
      t("admin.settings.serverLog.cleanupSuccess", {
        count: res.deleted_count,
        size: formatBytes(res.freed_bytes),
      }),
    );
    await loadAll();
  } catch (error) {
    appStore.showError(
      extractApiErrorMessage(error, t("admin.settings.serverLog.cleanupFailed")),
    );
  } finally {
    cleaning.value = false;
  }
}

onMounted(() => {
  void loadAll();
});
</script>
