from security import verify_password

stored_hash = "pbkdf2:sha256:1000000$YZL0VqeZh3FCuV9q$ba3db2d5729e08580536e4e41c4a85cfd0c328b0c4ff67b94fcb97108ff07ac9"

print("correct password gives:", verify_password(stored_hash, "TestPassword123!"))
print("incorrect password gives:", verify_password(stored_hash, "WrongPassword456!"))

