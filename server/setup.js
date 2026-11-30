const fs = require('fs');
const path = require('path');

const supabaseFuncsDir = path.join(__dirname, '../supabase/functions');
const newFuncsDir = path.join(__dirname, 'src/functions');

if (!fs.existsSync(newFuncsDir)) {
    fs.mkdirSync(newFuncsDir, { recursive: true });
}

const folders = fs.readdirSync(supabaseFuncsDir).filter(f => fs.statSync(path.join(supabaseFuncsDir, f)).isDirectory());

folders.forEach(folder => {
    const filePath = path.join(supabaseFuncsDir, folder, 'index.ts');
    if (fs.existsSync(filePath)) {
        let content = fs.readFileSync(filePath, 'utf-8');

        // Remove Deno serve import
        content = content.replace(/import\s+{\s*serve\s*}\s+from\s+["']https:\/\/deno\.land\/std@[^"']+["'];?/g, '');

        // Replace serve(...)
        content = content.replace(/serve\(\s*async\s*\(\s*req\s*\)\s*=>\s*{/, 'export const handler = async (req: Request): Promise<Response> => {');

        // Replace the final '});' of the serve block
        content = content.replace(/}\);\s*$/, '}');

        // Replace Deno.env.get('KEY') with process.env.KEY or process.env['KEY']
        content = content.replace(/Deno\.env\.get\(\s*['"](\w+)['"]\s*\)/g, 'process.env.$1');
        content = content.replace(/Deno\.env\.get/g, 'process.env');

        const newFilePath = path.join(newFuncsDir, `${folder}.ts`);
        fs.writeFileSync(newFilePath, content);
        console.log(`Migrated ${folder}`);
    }
});
