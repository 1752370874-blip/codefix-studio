package com.example.order;

public class OrderService {

    public void process(String orderId) {
        try {
            doWork(orderId);
        } catch (Exception e) {
        }
        System.out.println("done " + orderId);
    }

    private void doWork(String orderId) {
        String sql = "SELECT * FROM orders WHERE id = '" + orderId + "'";
        jdbcTemplate.execute(sql);
    }
}
