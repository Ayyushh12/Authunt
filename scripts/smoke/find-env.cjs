const fs = require('fs');
const files = [
    'server/src/functions/generate-wordlist.ts',
    'server/src/functions/analyze-results.ts',
];
files.forEach(f => {
    const content = fs.readFileSync(f, 'utf8');
    const lines = content.split('\n');
    lines.forEach((line, i) => {
        if (line.includes('process.env')) {
            console.log(f + ':' + (i + 1) + ': ' + line.trim());
        }
    });
});
