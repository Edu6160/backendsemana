const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

// 🔑 chave secreta do token (em produção coloque no .env)
const SECRET = "minha_chave_super_secreta";

// Banco de dados fake (substitua por um banco real depois)
const users = [];

// 📌 Rota de cadastro
app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  // Verifica se usuário já existe
  const userExists = users.find(u => u.username === username);
  if (userExists) return res.status(400).json({ message: "Usuário já existe" });

  // Criptografa senha
  const hashedPassword = await bcrypt.hash(password, 10);
  users.push({ username, password: hashedPassword });

  return res.status(201).json({ message: "Usuário registrado com sucesso!" });
});

// 📌 Rota de login
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const user = users.find(u => u.username === username);
  if (!user) return res.status(400).json({ message: "Usuário não encontrado" });

  // Compara senha
  const isValid = await bcrypt.compare(password, user.password);
  if (!isValid) return res.status(401).json({ message: "Senha inválida" });

  // Gera token
  const token = jwt.sign({ username }, SECRET, { expiresIn: "1h" });

  return res.json({ message: "Login bem-sucedido", token });
});

// 📌 Rota protegida
app.get("/profile", (req, res) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Token não fornecido" });

  jwt.verify(token, SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Token inválido" });
    return res.json({ message: "Bem-vindo ao perfil!", user });
  });
});

app.listen(3000, () => console.log("🚀 API rodando na porta 3000"));
