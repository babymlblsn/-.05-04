using MySqlConnector;

public static class Calculations
{
    public static decimal OrderTotal(MySqlConnection c, int orderId)
    {
        // Сумма по материалам для всех строк заказа
        decimal materialsTotal = 0m;
        using (var cmd = new MySqlCommand(@"
            SELECT COALESCE(SUM(ol.quantity * mn.norm * m.price), 0)
            FROM order_lines ol
            JOIN material_norms mn ON mn.product_id = ol.product_id
            JOIN materials m ON m.id = mn.material_id
            WHERE ol.order_id = @orderId", c))
        {
            cmd.Parameters.AddWithValue("@orderId", orderId);
            materialsTotal = Convert.ToDecimal(cmd.ExecuteScalar());
        }

        // Сумма по операциям для всех строк заказа
        decimal operationsTotal = 0m;
        using (var cmd = new MySqlCommand(@"
            SELECT COALESCE(SUM(ol.quantity * onrm.hours * o.rate_hour), 0)
            FROM order_lines ol
            JOIN operation_norms onrm ON onrm.product_id = ol.product_id
            JOIN operations o ON o.id = onrm.operation_id
            WHERE ol.order_id = @orderId", c))
        {
            cmd.Parameters.AddWithValue("@orderId", orderId);
            operationsTotal = Convert.ToDecimal(cmd.ExecuteScalar());
        }

        // Округление один раз до копеек
        return Math.Round(materialsTotal + operationsTotal, 2, MidpointRounding.AwayFromZero);
    }
}