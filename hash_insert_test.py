from security import hash_password

plain = "TestPassword123!"
hashed = hash_password(plain)

print("PLAIN:", plain)
print("HASH:", hashed)