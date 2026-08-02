// const database = localStorage.getItem("database")
// const password = mod.generate_secure_password()
// const master_password = "hello"
// const salt = mod.generate_salt()
// const master_key = mod.derive_key(master_password, salt)
// const encrypted_password = mod.encrypt_with_key(master_key, password)
// const decrypted_password = mod.decrypt_with_key(master_key, encrypted_password)
// console.log(decrypted_password)
const obj = { value: "hello" }
const mod = require("./pkg/rsvault.js")
console.log(mod)
