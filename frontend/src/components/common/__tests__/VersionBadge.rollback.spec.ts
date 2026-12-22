import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const { getRollbackVersions } = vi.hoisted(() => ({
  getRollbackVersions: vi.fn(),
}))

vi.mock('@/api/admin/system', () => ({
  performUpdate: vi.fn(),
  restartService: vi.fn(),
  getRollbackVersions,
  rollback: vi.fn(),
}))

vi.mock('@/stores', () => ({
  useAuthStore: () => ({ isAdmin: true }),
  useAppStore: () => ({
    currentVersion: '0.2.33',
    latestVersion: '0.2.33',
    hasUpdate: false,
    buildType: 'release',
    versionLoading: false,
    releaseInfo: null,
    fetchVersion: vi.fn(),
    clearVersionCache: vi.fn(),
  }),
}))

vi.mock('vue-i18n', () => ({
  useI18n: () => ({ t: (key: string) => key }),
}))

vi.mock('@/composables/useClipboard', () => ({
  useClipboard: () => ({ copied: false, copyToClipboard: vi.fn() }),
}))

import VersionBadge from '../VersionBadge.vue'

enableAutoUnmount(afterEach)

describe('VersionBadge rollback repo anchoring', () => {
  beforeEach(() => {
    getRollbackVersions.mockReset()
    getRollbackVersions.mockResolvedValue({
      versions: [
        {
          version: '0.2.32',
          published_at: '2026-12-22T00:00:00Z',
          html_url: 'https://github.com/sunbeamomni/sub2api/releases/tag/v0.2.32',
        },
      ],
    })
  })

  it('renders script and Docker rollback commands anchored to sunbeamomni/sub2api and GHCR', async () => {
    const wrapper = mount(VersionBadge, {
      global: {
        stubs: {
          Icon: true,
        },
      },
    })

    // Open dropdown
    await wrapper.get('button').trigger('click')
    await flushPromises()

    // Open rollback panel
    const rollbackTrigger = wrapper
      .findAll('button')
      .find((btn) => btn.text().includes('version.rollback'))
    expect(rollbackTrigger).toBeDefined()
    await rollbackTrigger!.trigger('click')
    await flushPromises()

    expect(getRollbackVersions).toHaveBeenCalledOnce()

    // Select a target version from the list
    const versionBtn = wrapper
      .findAll('button')
      .find((btn) => btn.text().includes('v0.2.32'))
    expect(versionBtn).toBeDefined()
    await versionBtn!.trigger('click')
    await flushPromises()

    // Default manual tab is script rollback
    const codeScript = wrapper.find('code')
    expect(codeScript.exists()).toBe(true)
    expect(codeScript.text()).toContain(
      'https://raw.githubusercontent.com/sunbeamomni/sub2api/v0.2.32/deploy/install.sh'
    )
    expect(codeScript.text()).not.toContain('Wei-Shaw')

    // Switch manual tab to docker rollback
    const dockerTab = wrapper
      .findAll('button')
      .find((btn) => btn.text().includes('version.deployDocker'))
    expect(dockerTab).toBeDefined()
    await dockerTab!.trigger('click')
    await flushPromises()

    const codeDocker = wrapper.find('code')
    expect(codeDocker.text()).toContain('image: ghcr.io/sunbeamomni/sub2api:0.2.32')
    expect(codeDocker.text()).not.toContain('weishaw/sub2api')
  })
})
