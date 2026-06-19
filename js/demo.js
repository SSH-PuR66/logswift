/**
 * Client-side simulation of LogSift's templatization engine.
 * Runs entirely in browser for the interactive demo on the documentation site.
 */

const MASKS = [
    [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, '<TIMESTAMP>'],
    [/\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b/g, '<TIME>'],
    [/\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, '<UUID>'],
    [/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, '<IP>'],
    [/\b[\w.+-]+@[\w-]+\.[\w.]+\b/g, '<EMAIL>'],
    [/(?:https?|ftp):\/\/\S+/g, '<URL>'],
    [/(?<![\w\/])(?:\/[\w.\-]+){2,}/g, '<PATH>'],
    [/\b[0-9a-fA-F]{12,}\b/g, '<HEX>'],
    [/\b\d+(?:\.\d+)?(?:ms|s|us|µs|kb|mb|gb|KB|MB|GB|%)\b/g, '<MEASURE>'],
    [/\b\d+\b/g, '<NUM>']
];

const LEVEL_RE = /\b(TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|CRITICAL|PANIC)\b/i;

const SEVERITY_ORDER = {
    'FATAL': 5, 'CRITICAL': 5, 'PANIC': 5,
    'ERROR': 4,
    'WARN': 3, 'WARNING': 3,
    'INFO': 2,
    'DEBUG': 1, 'TRACE': 1
};

function templatize(line) {
    let s = line.trim();
    for (const [regex, token] of MASKS) {
        s = s.replace(regex, token);
    }
    return s.replace(/\s+/g, ' ').substring(0, 400);
}

function detectLevel(line) {
    const match = line.match(LEVEL_RE);
    return match ? match[1].toUpperCase() : 'INFO';
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function runDemo() {
    const rawInput = document.getElementById('raw-input').value;
    const outputEl = document.getElementById('output');

    if (!rawInput.trim()) {
        outputEl.innerHTML = '<span class="placeholder-text">No input provided. Paste some log lines first.</span>';
        return;
    }

    const lines = rawInput.trim().split('\n').filter(l => l.trim());
    const clusters = new Map();

    for (const line of lines) {
        const tpl = templatize(line);
        const level = detectLevel(line);

        if (!clusters.has(tpl)) {
            clusters.set(tpl, {
                count: 0,
                level: level,
                example: line.trim().substring(0, 120)
            });
        }

        const cluster = clusters.get(tpl);
        cluster.count++;
    }

    // Sort: severity descending, then count descending
    const sorted = Array.from(clusters.entries()).sort(([, a], [, b]) => {
        const sevDiff = (SEVERITY_ORDER[b.level] || 0) - (SEVERITY_ORDER[a.level] || 0);
        return sevDiff !== 0 ? sevDiff : b.count - a.count;
    });

    const totalLines = lines.length;
    const uniquePatterns = sorted.length;
    const compression = Math.round(totalLines / Math.max(uniquePatterns, 1));

    // Build output HTML
    let html = '';
    html += `<span class="stat-line">${totalLines.toLocaleString()} lines &rarr; ${uniquePatterns} patterns (compression ${compression.toLocaleString()}&times;)</span>\n\n`;
    html += `  ${'COUNT'.padStart(9)}  ${'%'.padStart(5)}  ${'LEVEL'.padEnd(8)}  TEMPLATE\n`;
    html += '  ' + '-'.repeat(95) + '\n';

    for (const [tpl, data] of sorted) {
        const pct = ((data.count / totalLines) * 100).toFixed(1);

        // Determine CSS class based on level
        let levelClass = 'level-info';
        if (data.level === 'ERROR' || data.level === 'FATAL' || data.level === 'CRITICAL') {
            levelClass = 'level-error';
        } else if (data.level === 'WARN' || data.level === 'WARNING') {
            levelClass = 'level-warn';
        }

        // Surprise score for flagging interesting patterns
        const surprise = (SEVERITY_ORDER[data.level] || 1) * -Math.log10(Math.max(parseFloat(pct), 0.000001) / 100);
        const flag = surprise > 6 ? ' <span class="flag">*</span>' : '';

        html += `  ${String(data.count).padStart(9)}  ${pct.padStart(4)}%  <span class="${levelClass}">${data.level.padEnd(8)}</span> ${escapeHtml(tpl.substring(0, 85))}${flag}\n`;
    }

    // Rare errors section
    const rareErrors = sorted.filter(([, d]) =>
        ['ERROR', 'FATAL', 'CRITICAL', 'WARN', 'WARNING'].includes(d.level) && d.count <= 3
    );

    if (rareErrors.length > 0) {
        html += `\n  <span class="rare-header">* ${rareErrors.length} rare error/warn patterns (&le;3 hits)</span>\n`;
        for (const [, data] of rareErrors.slice(0, 5)) {
            html += `    . ${escapeHtml(data.example.substring(0, 110))}\n`;
        }
    }

    outputEl.innerHTML = html;
}

function clearDemo() {
    document.getElementById('raw-input').value = '';
    document.getElementById('output').innerHTML = '<span class="placeholder-text">Click "Run LogSift" to see patterns...</span>';
}