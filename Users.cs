using MySqlConnector;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

public record UserInput(string Login, string Password, string FullName, string Role, bool Blocked);
public record LoginInput(string Login, string Password, int[] Pieces);
public record LoginResult(bool Success, string Message, int? UserId = null, string? Role = null);

public static class Users
{
    public const string Wrong = "Вы ввели неверный логин или пароль. Пожалуйста проверьте ещё раз введенные данные";
    public const string Blocked = "Вы заблокированы. Обратитесь к администратору";

    public static string Hash(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100000, HashAlgorithmName.SHA256, 32);
        return $"100000:{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
    }

    public static bool Verify(string password, string value)
    {
        var v = value.Split(':');
        var actual = Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(v[1]), int.Parse(v[0]), HashAlgorithmName.SHA256, 32);
        return CryptographicOperations.FixedTimeEquals(actual, Convert.FromBase64String(v[2]));
    }

    public static string Normalize(string login) => login.Trim().ToLowerInvariant();

    static void Validate(UserInput u, bool passwordRequired)
    {
        if (!Regex.IsMatch(Normalize(u.Login), "^[a-z0-9_-]{4,64}$"))
            throw new ArgumentException("Логин: 4–64 латинских буквы, цифры, _ или -.");
        if ((passwordRequired || u.Password.Length > 0) && u.Password.Length < 8)
            throw new ArgumentException("Пароль: не менее 8 символов.");
        if (string.IsNullOrWhiteSpace(u.FullName) || u.FullName.Length > 160)
            throw new ArgumentException("Заполнить имя (до 160 символов).");
        if (u.Role is not ("Administrator" or "User"))
            throw new ArgumentException("Неизвестная роль.");
    }

    public static int Add(MySqlConnection c, UserInput u)
    {
        Validate(u, true);
        var login = Normalize(u.Login);
        var hash = Hash(u.Password);

        using (var cmd = new MySqlCommand(
            "INSERT INTO users(login, password_hash, full_name, role, blocked) " +
            "VALUES(@l, @p, @f, @r, 0); SELECT LAST_INSERT_ID();", c))
        {
            cmd.Parameters.AddWithValue("@l", login);
            cmd.Parameters.AddWithValue("@p", hash);
            cmd.Parameters.AddWithValue("@f", u.FullName);
            cmd.Parameters.AddWithValue("@r", u.Role);
            return Convert.ToInt32(cmd.ExecuteScalar());
        }
    }

    public static void Edit(MySqlConnection c, int id, UserInput u)
    {
        Validate(u, false);
        var login = Normalize(u.Login);

        if (u.Password.Length > 0)
        {
            var hash = Hash(u.Password);
            using (var cmd = new MySqlCommand(
                "UPDATE users SET login=@l, password_hash=@p, full_name=@f, role=@r WHERE id=@id", c))
            {
                cmd.Parameters.AddWithValue("@l", login);
                cmd.Parameters.AddWithValue("@p", hash);
                cmd.Parameters.AddWithValue("@f", u.FullName);
                cmd.Parameters.AddWithValue("@r", u.Role);
                cmd.Parameters.AddWithValue("@id", id);
                cmd.ExecuteNonQuery();
            }
        }
        else
        {
            using (var cmd = new MySqlCommand(
                "UPDATE users SET login=@l, full_name=@f, role=@r WHERE id=@id", c))
            {
                cmd.Parameters.AddWithValue("@l", login);
                cmd.Parameters.AddWithValue("@f", u.FullName);
                cmd.Parameters.AddWithValue("@r", u.Role);
                cmd.Parameters.AddWithValue("@id", id);
                cmd.ExecuteNonQuery();
            }
        }
    }

    public static LoginResult Login(MySqlConnection c, LoginInput u, bool puzzleOk)
    {
        var login = Normalize(u.Login);

        int userId;
        string hash;
        string role;
        bool blocked;
        int attempts;

        using (var cmd = new MySqlCommand(
            "SELECT id, password_hash, role, blocked, failed_attempts FROM users WHERE login=@l", c))
        {
            cmd.Parameters.AddWithValue("@l", login);
            using (var r = cmd.ExecuteReader())
            {
                if (!r.Read())
                    return new LoginResult(false, Wrong);

                userId = r.GetInt32(0);
                hash = r.GetString(1);
                role = r.GetString(2);
                blocked = r.GetBoolean(3);
                attempts = r.GetInt32(4);
            }
        }

        if (blocked)
            return new LoginResult(false, Blocked);

        if (string.IsNullOrEmpty(u.Password))
            return new LoginResult(false, Wrong);

        bool passwordOk = Verify(u.Password, hash);
        if (!passwordOk || !puzzleOk)
        {
            attempts++;
            bool nowBlocked = attempts >= 3;

            using (var cmd = new MySqlCommand(
                "UPDATE users SET failed_attempts=@a, blocked=@b WHERE id=@id", c))
            {
                cmd.Parameters.AddWithValue("@a", attempts);
                cmd.Parameters.AddWithValue("@b", nowBlocked ? 1 : 0);
                cmd.Parameters.AddWithValue("@id", userId);
                cmd.ExecuteNonQuery();
            }

            return new LoginResult(false, nowBlocked ? Blocked : Wrong);
        }

        using (var cmd = new MySqlCommand(
            "UPDATE users SET failed_attempts=0 WHERE id=@id", c))
        {
            cmd.Parameters.AddWithValue("@id", userId);
            cmd.ExecuteNonQuery();
        }

        return new LoginResult(true, "Вход выполнен", userId, role);
    }
}