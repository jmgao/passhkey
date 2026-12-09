package dev.passhkey.plugin

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class PasshkeyPluginHostTest {
    private class FakeHost(
        val name: String,
        var finishing: Boolean = false,
        var destroyed: Boolean = false,
        var resumed: Boolean = false,
    )

    private class FakePlugin

    private fun newCoordinator(
        isApprovalVisible: () -> Boolean = { false },
        onIgnored: () -> Unit = {},
    ) = PluginHostCoordinator<FakeHost, FakePlugin>(
        isLiveHost = { !it.finishing && !it.destroyed },
        isHostResumed = { !it.finishing && !it.destroyed && it.resumed },
        isApprovalVisible = isApprovalVisible,
        onQueuedDeepLinkIgnored = onIgnored,
    )

    @Test
    fun coldStartPreservesFirstQueuedDeepLinkAndStaysReadyAcrossBackgroundStop() {
        var ignored = 0
        val coordinator = newCoordinator(onIgnored = { ignored++ })
        val plugin = FakePlugin()
        val host1 = FakeHost("main-1")
        val attached = mutableListOf<FakeHost>()
        val binding = coordinator.HostBinding(plugin, host1) { attached.add(it) }

        assertNull(coordinator.dispatchPairingDeepLink("passhkey://pair?cold"))

        assertTrue(binding.bindHost(host1))
        assertEquals(listOf(host1), attached)
        assertSame(plugin, coordinator.activePlugin)
        assertFalse(coordinator.isAppForeground)

        // A second deep link arriving before pairingReady must not overwrite the unread URI.
        assertNull(coordinator.dispatchPairingDeepLink("passhkey://pair?cold-overwrite"))
        assertEquals(1, ignored)

        host1.resumed = true
        binding.updateVisibility(host1, true)
        assertTrue(coordinator.isAppForeground)

        assertEquals("passhkey://pair?cold", binding.takePendingPairingUri(managerHost = host1))
        assertNull(binding.takePendingPairingUri(managerHost = host1))
        assertSame(plugin, coordinator.dispatchPairingDeepLink("passhkey://pair?live"))

        // Pausing/stopping without destroying clears foreground but keeps the WebView listener live.
        host1.resumed = false
        binding.updateVisibility(host1, false)
        assertFalse(coordinator.isAppForeground)
        assertSame(plugin, coordinator.dispatchPairingDeepLink("passhkey://pair?background-resume"))
    }

    @Test
    fun approvalActivitySuppressesForegroundEvenWhileHostIsResumed() {
        var approvalVisible = false
        val coordinator = newCoordinator(isApprovalVisible = { approvalVisible })
        val plugin = FakePlugin()
        val host = FakeHost("main-1", resumed = true)
        val binding = coordinator.HostBinding(plugin, host) {}
        assertTrue(binding.bindHost(host))
        assertTrue(coordinator.isAppForeground)

        approvalVisible = true
        assertFalse(coordinator.isAppForeground)

        approvalVisible = false
        assertTrue(coordinator.isAppForeground)
    }

    @Test
    fun recreatedActivityInUnfocusedSplitScreenBindsAndDrainsWithoutBeingForeground() {
        val coordinator = newCoordinator()
        val plugin = FakePlugin()
        val host1 = FakeHost("main-1", resumed = true)
        val attached = mutableListOf<FakeHost>()
        val binding = coordinator.HostBinding(plugin, host1) { attached.add(it) }
        binding.bindHost(host1)
        assertNull(binding.takePendingPairingUri(managerHost = host1))

        // MainActivity #1 exits while BleGattService keeps the process alive.
        host1.resumed = false
        host1.destroyed = true
        binding.onDestroy(host1)
        assertNull(coordinator.activePlugin)
        assertFalse(coordinator.isAppForeground)

        // External camera scan arrives while no Activity is open.
        assertNull(coordinator.dispatchPairingDeepLink("passhkey://pair?after-destroy"))

        // MainActivity #2 opens in a paused/STARTED split-screen pane (not RESUMED).
        val host2 = FakeHost("main-2", resumed = false)
        assertEquals("passhkey://pair?after-destroy", binding.takePendingPairingUri(managerHost = host2))
        assertEquals(listOf(host1, host2), attached)
        assertSame(host2, binding.currentHost)
        assertSame(plugin, coordinator.activePlugin)
        assertFalse(coordinator.isAppForeground)
        assertSame(host2, binding.resolveLiveHost(managerHost = host2))
        assertEquals(2, attached.size)

        // Subsequent deep links still dispatch to the live WebView listener, and resuming
        // restores foreground status.
        assertSame(plugin, coordinator.dispatchPairingDeepLink("passhkey://pair?split-live"))
        host2.resumed = true
        binding.updateVisibility(host2, true)
        assertTrue(coordinator.isAppForeground)
    }

    @Test
    fun loadDuringOnCreateAttachesSecondHostBeforeOnResumeAndWaitsForNewWebViewDrain() {
        val coordinator = newCoordinator()
        val plugin = FakePlugin()
        val host1 = FakeHost("main-1", resumed = true)
        val attached = mutableListOf<FakeHost>()
        val binding = coordinator.HostBinding(plugin, host1) { attached.add(it) }
        binding.bindHost(host1)
        assertNull(binding.takePendingPairingUri(managerHost = host1))

        host1.resumed = false
        host1.destroyed = true
        binding.onDestroy(host1)

        val host2 = FakeHost("main-2", resumed = false)
        assertTrue(binding.bindHost(host2))
        assertEquals(listOf(host1, host2), attached)
        assertSame(host2, binding.currentHost)
        assertSame(plugin, coordinator.activePlugin)
        assertFalse(coordinator.isAppForeground)

        assertNull(coordinator.dispatchPairingDeepLink("passhkey://pair?during-create"))
        assertEquals("passhkey://pair?during-create", binding.takePendingPairingUri(managerHost = host2))

        host2.resumed = true
        binding.updateVisibility(host2, true)
        assertTrue(coordinator.isAppForeground)
    }

    @Test
    fun overlappingDestroyAndDyingContextualCallsNeverClobberNewHostOrStealDeepLink() {
        val coordinator = newCoordinator()
        val plugin = FakePlugin()
        val host1 = FakeHost("main-1", resumed = true)
        val attached = mutableListOf<FakeHost>()
        val binding = coordinator.HostBinding(plugin, host1) { attached.add(it) }
        binding.bindHost(host1)
        assertNull(binding.takePendingPairingUri(managerHost = host1))

        host1.finishing = true
        assertFalse(coordinator.isAppForeground)
        assertNull(coordinator.dispatchPairingDeepLink("passhkey://pair?handoff"))

        val host2 = FakeHost("main-2", resumed = true)
        assertNull(
            binding.takePendingPairingUri(
                managerHost = host2,
                contextualHost = host1,
                isContextual = true,
            ),
        )
        assertNull(
            binding.resolveLiveHost(
                managerHost = host2,
                contextualHost = host1,
                isContextual = true,
            ),
        )

        assertTrue(binding.bindHost(host2))
        assertEquals("passhkey://pair?handoff", binding.takePendingPairingUri(managerHost = host2))

        host1.destroyed = true
        binding.updateVisibility(host1, false)
        binding.onDestroy(host1)

        assertSame(host2, binding.currentHost)
        assertSame(plugin, coordinator.activePlugin)
        assertTrue(coordinator.isAppForeground)
        assertSame(plugin, coordinator.dispatchPairingDeepLink("passhkey://pair?after-late-destroy"))
        assertEquals(listOf(host1, host2), attached)
    }
}
