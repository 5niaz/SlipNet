package app.slipnet.presentation.profiles

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import app.slipnet.tunnel.TorBridgeScanner
import app.slipnet.tunnel.TorBridgeScanner.Source
import app.slipnet.tunnel.TorBridgeScanner.TestResult
import app.slipnet.tunnel.TorBridgeScanner.Transport
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

enum class BridgeScanPhase { IDLE, FETCHING, TESTING, DONE }

data class TorBridgeScanUiState(
    val sources: Set<Source> = Source.entries.toSet(),
    val customUrls: String = "",
    val maxPerSource: Int = 300,
    val timeoutMs: Int = 4000,
    val phase: BridgeScanPhase = BridgeScanPhase.IDLE,
    val log: List<String> = emptyList(),
    val total: Int = 0,
    val tested: Int = 0,
    val failed: Int = 0,
    /** Healthy bridges, fastest first. */
    val healthy: List<TestResult> = emptyList(),
    val selected: Set<String> = emptySet(),
    val filter: Transport? = null,
) {
    val isRunning get() = phase == BridgeScanPhase.FETCHING || phase == BridgeScanPhase.TESTING
    val visible get() = if (filter == null) healthy else healthy.filter { it.entry.transport == filter }
}

/**
 * Drives [TorBridgeScanner]: fetch public bridges, test them from this network,
 * keep the healthy ones sorted by latency and let the user pick which to use.
 */
@HiltViewModel
class TorBridgeScannerViewModel @Inject constructor() : ViewModel() {

    private val scanner = TorBridgeScanner()
    private val _state = MutableStateFlow(TorBridgeScanUiState())
    val state: StateFlow<TorBridgeScanUiState> = _state.asStateFlow()
    private var job: Job? = null

    fun toggleSource(s: Source) = _state.update {
        it.copy(sources = if (s in it.sources) it.sources - s else it.sources + s)
    }
    fun setCustomUrls(v: String) = _state.update { it.copy(customUrls = v) }
    fun setMaxPerSource(v: Int) = _state.update { it.copy(maxPerSource = v) }
    fun setTimeout(v: Int) = _state.update { it.copy(timeoutMs = v) }
    fun setFilter(t: Transport?) = _state.update { it.copy(filter = t) }

    fun toggleSelected(key: String) = _state.update {
        it.copy(selected = if (key in it.selected) it.selected - key else it.selected + key)
    }
    fun selectFastest(n: Int) = _state.update { st ->
        st.copy(selected = st.visible.take(n).map { it.entry.key }.toSet())
    }
    fun clearSelection() = _state.update { it.copy(selected = emptySet()) }

    /** Bridge lines to hand to the profile: the selection, or the 10 fastest if nothing is selected. */
    fun linesForProfile(): String {
        val st = _state.value
        val picked = if (st.selected.isEmpty()) st.visible.take(10)
                     else st.healthy.filter { it.entry.key in st.selected }
        return picked.joinToString("\n") { it.entry.line }
    }
    fun allHealthyLines(): String = _state.value.visible.joinToString("\n") { it.entry.line }

    private fun log(msg: String) = _state.update { it.copy(log = (it.log + msg).takeLast(40)) }

    fun start() {
        if (_state.value.isRunning) return
        val st = _state.value
        val custom = st.customUrls.lines().map { it.trim() }.filter { it.startsWith("http") }
        if (st.sources.isEmpty() && custom.isEmpty()) { log("Select at least one source"); return }
        _state.update {
            it.copy(phase = BridgeScanPhase.FETCHING, log = emptyList(), total = 0, tested = 0,
                failed = 0, healthy = emptyList(), selected = emptySet())
        }
        job = viewModelScope.launch {
            try {
                val entries = scanner.fetchBridges(st.sources, custom, st.maxPerSource) { log(it) }
                if (entries.isEmpty()) {
                    log("No bridges could be downloaded. Check your connection, or add a custom list URL.")
                    _state.update { it.copy(phase = BridgeScanPhase.DONE) }
                    return@launch
                }
                runTests(entries, st.timeoutMs)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("Error: ${e.message}")
                _state.update { it.copy(phase = BridgeScanPhase.DONE) }
            }
        }
    }

    /** Re-test only the bridges that passed last time (latency changes, some die). */
    fun retestHealthy() {
        if (_state.value.isRunning) return
        val entries = _state.value.healthy.map { it.entry }
        if (entries.isEmpty()) return
        _state.update { it.copy(healthy = emptyList(), selected = emptySet(), failed = 0, tested = 0) }
        job = viewModelScope.launch { runTests(entries, _state.value.timeoutMs) }
    }

    private suspend fun runTests(entries: List<TorBridgeScanner.BridgeEntry>, timeoutMs: Int) {
        _state.update { it.copy(phase = BridgeScanPhase.TESTING, total = entries.size, tested = 0) }
        log("Testing ${entries.size} bridges…")
        scanner.test(entries, TorBridgeScanner.Config(connectTimeoutMs = timeoutMs)).collect { r ->
            _state.update { s ->
                if (r.ok) {
                    val list = s.healthy.toMutableList()
                    val idx = list.indexOfFirst { it.latencyMs > r.latencyMs }.let { if (it < 0) list.size else it }
                    list.add(idx, r)
                    s.copy(tested = s.tested + 1, healthy = list)
                } else s.copy(tested = s.tested + 1, failed = s.failed + 1)
            }
        }
        val done = _state.value
        log("Done: ${done.healthy.size} healthy of ${done.total}")
        _state.update { it.copy(phase = BridgeScanPhase.DONE) }
    }

    fun stop() {
        job?.cancel(); job = null
        _state.update { if (it.isRunning) it.copy(phase = BridgeScanPhase.DONE) else it }
        log("Stopped")
    }

    override fun onCleared() { job?.cancel() }
}
