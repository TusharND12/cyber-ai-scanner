import { spawn } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const runPythonScript = (scriptName, args = []) => {
  return new Promise((resolve, reject) => {
    const enginePath = process.env.SECURITY_ENGINE_PATH || path.join(__dirname, '..', '..', 'security-engine');
    const scriptPath = path.join(enginePath, scriptName);
    const pythonCmd = process.env.PYTHON_PATH || 'python';
    
    const proc = spawn(pythonCmd, [scriptPath, ...args], {
      cwd: enginePath,
      env: { ...process.env, PYTHONIOENCODING: 'utf-8' }
    });

    let stdout = '';
    let stderr = '';

    proc.stdout.on('data', (data) => { stdout += data.toString(); });
    proc.stderr.on('data', (data) => { stderr += data.toString(); });

    proc.on('close', (code) => {
      if (code !== 0) {
        try {
          const parsed = JSON.parse(stdout || '{}');
          resolve(parsed);
        } catch {
          reject(new Error(stderr || `Script exited with code ${code}`));
        }
      } else {
        try {
          const parsed = JSON.parse(stdout || '{}');
          resolve(parsed);
        } catch {
          resolve({ raw: stdout, error: stderr });
        }
      }
    });

    proc.on('error', (err) => reject(err));
  });
};
